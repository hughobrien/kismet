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

#ifndef __NRF51822_DECODE_H__
#define __NRF51822_DECODE_H__

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

struct nrf51822_decoded_frame {
    // Full LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR (DLT 256) frame: 10-byte btle_rf
    // pseudo-header followed by the S1-stripped BLE link layer packet (retaining
    // the 1-byte Coding Indicator after the Access Address for LE Coded PHY).
    std::vector<char> btle_rf_frame;

    uint8_t channel = 0;
    uint8_t monitor_channel = 0;
    uint8_t phy = 0;
    int8_t rssi = 0;
    uint64_t freq_khz = 0;
    bool crc_ok = false;

    static constexpr size_t btle_rf_hdr_len = 10;
    static constexpr uint8_t phy_coded = 2;
};

// Decode one Nordic nRF Sniffer v1/v2/v3 payload (bytes following the 6-byte
// UART header) into a LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR (DLT 256) frame.
// Returns false if the Nordic metadata header, channel, or length is malformed.
inline bool nrf51822_decode_frame(const uint8_t *content, size_t content_sz,
        nrf51822_decoded_frame& out) {
    // LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR (DLT 256) flags
    constexpr uint16_t btle_rf_flag_dewhitened = (1u << 0);
    constexpr uint16_t btle_rf_flag_signalvalid = (1u << 1);
    constexpr uint16_t btle_rf_flag_reference_access_valid = (1u << 4);
    constexpr uint16_t btle_rf_pdu_type_shift = 7; // bits 9:7
    constexpr uint16_t btle_rf_crc_checked = (1u << 10);
    constexpr uint16_t btle_rf_crc_valid = (1u << 11);
    constexpr uint16_t btle_rf_mic_checked = (1u << 12);
    constexpr uint16_t btle_rf_mic_valid = (1u << 13);
    constexpr uint16_t btle_rf_aux_type_shift = 12; // bits 13:12 when pdu_type == 1
    constexpr uint16_t btle_rf_phy_shift = 14;      // bits 15:14 (0=1M, 1=2M, 2=Coded)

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

    if (content == nullptr || content_sz < nrf_meta_len || content[0] != nrf_meta_len)
        return false;

    const uint8_t flags = content[1];
    const uint8_t channel = content[2];
    const uint8_t phy = (flags >> 4) & 0x07;
    const bool crc_ok = (flags & 0x01) != 0;

    const size_t pad_offset = (phy == nrf51822_decoded_frame::phy_coded) ?
        (nrf_meta_len + 7) : (nrf_meta_len + 6);

    if (content_sz <= pad_offset)
        return false;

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
            if (channel > 36)
                return false;
            monitor_channel = channel <= 10 ? channel + 1 : channel + 2;
            freq_khz = (2402 + (monitor_channel * 2)) * 1000;
            break;
    }

    // Clamp raw RSSI magnitude to [0, 127] before negating into signed dBm
    const int8_t rssi = content[3] > 127 ? -127 : -static_cast<int8_t>(content[3]);

    const size_t prefix_len = pad_offset - nrf_meta_len;
    const size_t suffix_len = content_sz - (pad_offset + 1);
    const size_t btle_len = prefix_len + suffix_len;
    const size_t conv_buf_len = nrf51822_decoded_frame::btle_rf_hdr_len + btle_len;

    out.btle_rf_frame.assign(conv_buf_len, 0);
    auto *hdr = reinterpret_cast<uint8_t *>(out.btle_rf_frame.data());
    uint8_t *payload = hdr + nrf51822_decoded_frame::btle_rf_hdr_len;

    memcpy(payload, content + nrf_meta_len, prefix_len);
    if (suffix_len > 0)
        memcpy(payload + prefix_len, content + pad_offset + 1, suffix_len);

    hdr[0] = monitor_channel;
    hdr[1] = static_cast<uint8_t>(rssi);
    hdr[2] = 0; // noise (unused)
    hdr[3] = 0; // access_offenses (unused)
    memcpy(hdr + 4, payload, 4); // reference_access_address

    const uint32_t aa =
        static_cast<uint32_t>(payload[0]) |
        (static_cast<uint32_t>(payload[1]) << 8) |
        (static_cast<uint32_t>(payload[2]) << 16) |
        (static_cast<uint32_t>(payload[3]) << 24);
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

    if (phy <= nrf51822_decoded_frame::phy_coded)
        bits |= (static_cast<uint16_t>(phy) << btle_rf_phy_shift);

    hdr[8] = static_cast<uint8_t>(bits & 0xFF);
    hdr[9] = static_cast<uint8_t>((bits >> 8) & 0xFF);

    out.channel = channel;
    out.monitor_channel = monitor_channel;
    out.phy = phy;
    out.rssi = rssi;
    out.freq_khz = freq_khz;
    out.crc_ok = crc_ok;

    return true;
}

#endif
