/*
    This file is part of Kismet

    Kismet is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 2 of the License, or
    (at your option) any later version.

    Kismet is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with Kismet; if not, write to the Free Software
    Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
*/

#include "datasource_nrf_51822.h"

#include <vector>

#include "endian_magic.h"

kis_datasource_nrf51822::rx_content kis_datasource_nrf51822::handle_rx_data_content(kis_packet *packet,
        kis_datachunk *datachunk, const uint8_t *content, size_t content_sz) {

    typedef struct {
        uint8_t monitor_channel;
        int8_t signal;
        int8_t noise;
        uint8_t access_offenses;
        uint8_t reference_access_address[4];
        uint16_t flags_le;
        uint8_t payload[0];
    } __attribute__((packed)) btle_rf;

    // LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR (DLT 256) flags
    const uint16_t btle_rf_flag_dewhitened = (1 << 0);
    const uint16_t btle_rf_flag_signalvalid = (1 << 1);
    const uint16_t btle_rf_flag_reference_access_valid = (1 << 4);
    const uint16_t btle_rf_pdu_type_shift = 7; // bits 9:7
    const uint16_t btle_rf_crc_checked = (1 << 10);
    const uint16_t btle_rf_crc_valid = (1 << 11);
    const uint16_t btle_rf_mic_checked = (1 << 12);
    const uint16_t btle_rf_mic_valid = (1 << 13);
    const uint16_t btle_rf_aux_type_shift = 12; // bits 13:12 when pdu_type == 1 (Auxiliary Advertising)
    const uint16_t btle_rf_phy_shift = 14;      // bits 15:14 (0=1M, 1=2M, 2=Coded)

    // Nordic Sniffer BLE payload metadata header is 10 bytes:
    //   [0]   metadata length (10)
    //   [1]   flags (bit0=CRC, bits2:1=dir/enc or aux_type, bit3=MIC or resolved, bits6:4=PHY)
    //   [2]   BLE channel index (0-39)
    //   [3]   RSSI magnitude (positive dBm, negated below)
    //   [4-5] event counter (LE)
    //   [6-9] firmware timestamp (v3) or delta time (v1/v2) (LE)
    // Followed by the BLE link layer packet with a radio-inserted S1 padding byte
    // after the 2-byte PDU header (offset 16 uncoded, offset 17 Coded PHY after CI).
    constexpr size_t nrf_meta_len = 10;
    constexpr uint8_t nrf_phy_coded = 2;

    if (content == nullptr || content_sz < nrf_meta_len || content[0] != nrf_meta_len) {
        packet->error = 1;
        if (content != nullptr) {
            packet->set_data((const char *) content, content_sz);
            datachunk->set_data(packet->data);
        }
        return rx_content::frame;
    }

    const uint8_t flags = content[1];
    const uint8_t channel = content[2];
    const uint8_t phy = (flags >> 4) & 0x07;
    const bool crc_ok = (flags & 0x01) != 0;

    // Offset of the hardware-inserted S1 padding byte within content:
    // Uncoded: meta(10) + AA(4) + hdr(1) + len(1) = 16
    // Coded:   meta(10) + AA(4) + CI(1) + hdr(1) + len(1) = 17
    const size_t pad_offset = (phy == nrf_phy_coded) ? (nrf_meta_len + 7) : (nrf_meta_len + 6);

    if (content_sz <= pad_offset) {
        packet->error = 1;
        packet->set_data((const char *) content, content_sz);
        datachunk->set_data(packet->data);
        return rx_content::frame;
    }

    uint8_t monitor_channel;
    uint64_t freq_khz;
    switch (channel) {
        case 37:
            monitor_channel = 0;
            freq_khz = 2402 * 1000;
            break;
        case 38:
            monitor_channel = 12;
            freq_khz = 2426 * 1000;
            break;
        case 39:
            monitor_channel = 39;
            freq_khz = 2480 * 1000;
            break;
        default:
            // Secondary advertising and data channels 0-36; RF channel skips 2426 MHz (ch 38)
            if (channel > 36) {
                packet->error = 1;
                packet->set_data((const char *) content, content_sz);
                datachunk->set_data(packet->data);
                return rx_content::frame;
            }
            monitor_channel = channel <= 10 ? channel + 1 : channel + 2;
            freq_khz = (2402 + (monitor_channel * 2)) * 1000;
            break;
    }

    // Clamp raw RSSI magnitude to [0, 127] before negating into signed dBm
    const int8_t rssi = content[3] > 127 ? -127 : -static_cast<int8_t>(content[3]);

    // BLE link layer bytes with the S1 padding byte stripped
    const size_t prefix_len = pad_offset - nrf_meta_len;
    const size_t suffix_len = content_sz - (pad_offset + 1);
    const size_t btle_len = prefix_len + suffix_len;
    const size_t conv_buf_len = sizeof(btle_rf) + btle_len;

    std::vector<char> conv_buf(conv_buf_len, 0);
    btle_rf *conv_header = reinterpret_cast<btle_rf *>(conv_buf.data());

    memcpy(conv_header->payload, content + nrf_meta_len, prefix_len);
    if (suffix_len > 0)
        memcpy(conv_header->payload + prefix_len, content + pad_offset + 1, suffix_len);

    conv_header->monitor_channel = monitor_channel;
    conv_header->signal = rssi;
    memcpy(conv_header->reference_access_address, conv_header->payload, 4);

    const uint32_t aa =
        static_cast<uint32_t>(conv_header->payload[0]) |
        (static_cast<uint32_t>(conv_header->payload[1]) << 8) |
        (static_cast<uint32_t>(conv_header->payload[2]) << 16) |
        (static_cast<uint32_t>(conv_header->payload[3]) << 24);
    const bool is_adv = (aa == 0x8E89BED6u);

    uint16_t bits = btle_rf_flag_dewhitened | btle_rf_flag_signalvalid |
        btle_rf_flag_reference_access_valid | btle_rf_crc_checked;
    if (crc_ok)
        bits |= btle_rf_crc_valid;

    if (is_adv) {
        if (channel < 37) {
            // Secondary-channel auxiliary advertising PDU on the advertising AA;
            // Nordic bits 2:1 map 1:1 to DLT 256 aux_pdu_type (0=AUX_ADV_IND,
            // 1=AUX_CHAIN_IND, 3=AUX_SCAN_RSP) in bits 13:12 when pdu_type == 1.
            const uint16_t aux_type = (flags >> 1) & 0x03;
            bits |= (1u << btle_rf_pdu_type_shift) | (aux_type << btle_rf_aux_type_shift);
        }
    } else {
        // Data physical channel PDU
        const bool dir_c2p = (flags & 0x02) != 0;
        bits |= ((dir_c2p ? 2u : 3u) << btle_rf_pdu_type_shift);
        if (flags & 0x04) {
            bits |= btle_rf_mic_checked;
            if (flags & 0x08)
                bits |= btle_rf_mic_valid;
        }
    }

    if (phy <= nrf_phy_coded)
        bits |= (static_cast<uint16_t>(phy) << btle_rf_phy_shift);

    conv_header->flags_le = kis_htole16(bits);

    datachunk->dlt = KDLT_BTLE_RADIO;
    packet->original_len = conv_buf_len;
    packet->set_data(conv_buf.data(), conv_buf_len);
    datachunk->set_data(packet->data);

    packet->signal_info.data_ok = true;
    packet->signal_info.signal_type = kis_l1_signal_type_dbm;
    packet->signal_info.signal_dbm = rssi;
    packet->signal_info.freq_khz = freq_khz;
    packet->signal_info.channel = fmt::format("{}", channel);

    if (crc_ok) {
        packet->crc_ok = true;
        packet->checksum_valid = true;

        auto decapchunk = packetchain->new_packet_component<kis_datachunk>();
        decapchunk->dlt = KDLT_BLUETOOTH_LE_LL;
        if (phy == nrf_phy_coded) {
            // DLT 256 keeps the 1-byte Coding Indicator after the Access Address
            // for Wireshark, while DLT 251 (bluetooth_btle::parse) expects AA
            // immediately followed by the PDU header.
            std::string decap;
            decap.reserve(btle_len - 1);
            decap.append(reinterpret_cast<const char *>(conv_header->payload), 4);
            decap.append(reinterpret_cast<const char *>(conv_header->payload) + 5, btle_len - 5);
            decapchunk->copy_raw_data(decap);
        } else {
            decapchunk->set_data(packet->data.substr(sizeof(btle_rf), btle_len));
        }
        packet->insert(pack_comp_decap, decapchunk);
    } else {
        packet->crc_ok = true;
        packet->checksum_valid = false;
        packet->filtered = true;
    }

    return rx_content::frame;
}

