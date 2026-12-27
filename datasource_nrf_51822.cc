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

#include "nrf51822_decode.h"

kis_datasource_nrf51822::rx_content kis_datasource_nrf51822::handle_rx_data_content(kis_packet *packet,
        kis_datachunk *datachunk, const uint8_t *content, size_t content_sz) {

    nrf51822_decoded_frame decoded;
    if (!nrf51822_decode_frame(content, content_sz, decoded)) {
        packet->error = 1;
        if (content != nullptr) {
            packet->set_data((const char *) content, content_sz);
            datachunk->set_data(packet->data);
        }
        return rx_content::frame;
    }

    const size_t conv_buf_len = decoded.btle_rf_frame.size();
    const size_t btle_len = conv_buf_len - nrf51822_decoded_frame::btle_rf_hdr_len;

    datachunk->dlt = KDLT_BTLE_RADIO;
    packet->original_len = conv_buf_len;
    packet->set_data(decoded.btle_rf_frame.data(), conv_buf_len);
    datachunk->set_data(packet->data);

    packet->signal_info.data_ok = true;
    packet->signal_info.signal_type = kis_l1_signal_type_dbm;
    packet->signal_info.signal_dbm = decoded.rssi;
    packet->signal_info.freq_khz = decoded.freq_khz;
    packet->signal_info.channel = fmt::format("{}", decoded.channel);

    if (decoded.crc_ok) {
        packet->crc_ok = true;
        packet->checksum_valid = true;

        auto decapchunk = packetchain->new_packet_component<kis_datachunk>();
        decapchunk->dlt = KDLT_BLUETOOTH_LE_LL;
        if (decoded.phy == nrf51822_decoded_frame::phy_coded) {
            // DLT 256 keeps the 1-byte Coding Indicator after the Access Address
            // for Wireshark, while DLT 251 (bluetooth_btle::parse) expects AA
            // immediately followed by the PDU header.
            const char *payload = decoded.btle_rf_frame.data() + nrf51822_decoded_frame::btle_rf_hdr_len;
            std::string decap;
            decap.reserve(btle_len - 1);
            decap.append(payload, 4);
            decap.append(payload + 5, btle_len - 5);
            decapchunk->copy_raw_data(decap);
        } else {
            decapchunk->set_data(packet->data.substr(nrf51822_decoded_frame::btle_rf_hdr_len, btle_len));
        }
        packet->insert(pack_comp_decap, decapchunk);
    } else {
        packet->crc_ok = true;
        packet->checksum_valid = false;
        packet->filtered = true;
    }

    return rx_content::frame;
}

