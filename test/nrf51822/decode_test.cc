/* Tests for Nordic nRF Sniffer v3 frame decoding (BLE 5 extended advertising,
 * >255-byte frames, secondary channel/frequency mapping, DLT 256 flags, and
 * Coded PHY S1/CI offsets) paired with bluetooth_btle::parse().
 *
 *   g++ -std=c++20 -Wall -g -fsanitize=address,undefined -DKS_STR_ENCODING_NONE -I. \
 *       test/nrf51822/decode_test.cc bluetooth_parsers/btle.cc kaitaistream.cc \
 *       -o /tmp/nrf51822_decode_test && /tmp/nrf51822_decode_test
 */

#include <cstdio>
#include <cstring>
#include <istream>
#include <memory>
#include <streambuf>
#include <string>
#include <vector>

#include "bluetooth_parsers/btle.h"
#include "kaitai/kaitaistream.h"
#include "nrf51822_decode.h"

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

struct mem_buf : std::streambuf {
    mem_buf(const char *p, size_t n) {
        char *b = const_cast<char *>(p);
        setg(b, b, b + n);
    }
};

static uint16_t read_u16le(const std::vector<char>& buf, size_t off) {
    return static_cast<uint16_t>(static_cast<uint8_t>(buf[off])) |
        (static_cast<uint16_t>(static_cast<uint8_t>(buf[off + 1])) << 8);
}

/* Build a synthetic Nordic Sniffer v3 payload (after the 6-byte UART header) */
static std::vector<uint8_t> make_nrf_payload(uint8_t flags, uint8_t chan, uint8_t rssi_mag,
        uint32_t aa, bool coded, uint8_t ci, uint8_t pdu_hdr,
        const std::vector<uint8_t>& pdu_body) {
    std::vector<uint8_t> v;
    v.push_back(10);                        // metadata length
    v.push_back(flags);
    v.push_back(chan);
    v.push_back(rssi_mag);
    v.insert(v.end(), { 0x00, 0x00 });      // event counter
    v.insert(v.end(), { 0x10, 0x20, 0x30, 0x40 }); // timestamp

    // Access Address (LE)
    v.push_back(aa & 0xFF);
    v.push_back((aa >> 8) & 0xFF);
    v.push_back((aa >> 16) & 0xFF);
    v.push_back((aa >> 24) & 0xFF);

    if (coded)
        v.push_back(ci);                    // Coding Indicator

    v.push_back(pdu_hdr);
    v.push_back(static_cast<uint8_t>(pdu_body.size()));
    v.push_back(0x00);                      // hardware-inserted S1 padding byte
    v.insert(v.end(), pdu_body.begin(), pdu_body.end());
    v.insert(v.end(), { 0xAA, 0xBB, 0xCC }); // CRC
    return v;
}

static bool parse_ll(const char *data, size_t len, bluetooth_btle& btle) {
    mem_buf mb(data, len);
    std::istream is(&mb);
    auto ks = std::make_shared<kaitai::kstream>(&is);
    try {
        btle.parse(ks);
        return true;
    } catch (...) {
        return false;
    }
}

static void test_primary_1m() {
    // ADV_IND on ch 37/38/39 with MAC 11:22:33:44:55:66 and Complete Name "TEST"
    const std::vector<uint8_t> body = {
        0x66, 0x55, 0x44, 0x33, 0x22, 0x11,
        0x05, 0x09, 'T', 'E', 'S', 'T',
    };
    const uint8_t chans[3] = { 37, 38, 39 };
    const uint8_t rf[3] = { 0, 12, 39 };
    const uint64_t freqs[3] = { 2402000, 2426000, 2480000 };

    for (int i = 0; i < 3; i++) {
        auto raw = make_nrf_payload(0x01, chans[i], 65, 0x8E89BED6u, false, 0, 0x40, body);
        nrf51822_decoded_frame d;
        CHECK(nrf51822_decode_frame(raw.data(), raw.size(), d));
        CHECK(d.crc_ok);
        CHECK(d.channel == chans[i]);
        CHECK(d.monitor_channel == rf[i]);
        CHECK(d.freq_khz == freqs[i]);
        CHECK(d.rssi == -65);
        // flags: dewhitened(0) | sigvalid(1) | ref_aa(4) | crc_chk(10) | crc_ok(11) = 0x0c13
        CHECK(read_u16le(d.btle_rf_frame, 8) == 0x0c13);
        // 10-byte btle_rf + AA(4) + hdr(2) + body(12) + CRC(3) = 31 bytes (S1 stripped)
        CHECK(d.btle_rf_frame.size() == 31);

        bluetooth_btle btle;
        CHECK(parse_ll(d.btle_rf_frame.data() + 10, d.btle_rf_frame.size() - 10, btle));
        CHECK(btle.has_advertising_address());
        CHECK(btle.advertising_address().mac_to_string() == "11:22:33:44:55:66");
        CHECK(btle.advertised_data()->size() == 1);
        CHECK((*btle.advertised_data())[0]->data() == "TEST");
    }
}

static void test_secondary_2m_oversized_aux_adv_ind() {
    // 250-byte AUX_ADV_IND PDU body -> 269-byte DLT 256 frame (exceeds legacy 255-byte cap):
    // ExtHdrLen=9 (flags=0x09: AdvA + ADI), AdvA=15:14:47:21:A1:27, ADI(SID=3, DID=0x123),
    // AD1: Name "BLE5-2M-TEST" (14 bytes), AD2: Manuf 0xFFFF + 222 bytes of 0x42 (226 bytes)
    std::vector<uint8_t> body = {
        0x09,                               // ExtHdrLen=9, AdvMode=0
        0x09,                               // Flags: AdvA (bit 0) + ADI (bit 3)
        0x27, 0xA1, 0x21, 0x47, 0x14, 0x15, // AdvA reversed
        0x23, 0x31,                         // ADI: DID=0x123, SID=3
        0x0D, 0x09, 'B', 'L', 'E', '5', '-', '2', 'M', '-', 'T', 'E', 'S', 'T',
        0xE1, 0xFF, 0xFF, 0xFF,             // len=225 (type+cid+222), type=0xFF, company=0xFFFF
    };
    body.insert(body.end(), 222, 0x42);
    CHECK(body.size() == 250);

    // flags: CRC ok (bit0=1), aux_type=0 AUX_ADV_IND (bits2:1=0), PHY=1 LE 2M (bits6:4=1) -> 0x11
    auto raw = make_nrf_payload(0x11, 1, 69, 0x8E89BED6u, false, 0, 0x47, body);
    CHECK(raw.size() == 270); // > 255 bytes

    nrf51822_decoded_frame d;
    CHECK(nrf51822_decode_frame(raw.data(), raw.size(), d));
    CHECK(d.monitor_channel == 2);          // BLE ch 1 -> RF ch 2 (2406 MHz)
    CHECK(d.freq_khz == 2406000);
    CHECK(d.phy == 1);
    CHECK(d.btle_rf_frame.size() == 269);   // 10 + 4 + 2 + 250 + 3
    // flags: 0x0c13 | pdu_type=1 (0x0080) | aux_type=0 | phy=1 (0x4000) = 0x4c93
    CHECK(read_u16le(d.btle_rf_frame, 8) == 0x4c93);

    bluetooth_btle btle;
    CHECK(parse_ll(d.btle_rf_frame.data() + 10, d.btle_rf_frame.size() - 10, btle));
    CHECK(btle.is_extended());
    CHECK(btle.has_advertising_address());
    CHECK(btle.advertising_address().mac_to_string() == "15:14:47:21:A1:27");
    CHECK(btle.has_adv_sid() && btle.adv_sid() == 3);
    CHECK(btle.advertised_data()->size() == 2);
    CHECK((*btle.advertised_data())[0]->data() == "BLE5-2M-TEST");
    CHECK((*btle.advertised_data())[1]->data().size() == 224); // 2-byte CID + 222 bytes

    // Channel 36 -> RF channel 38 (2478 MHz) and aux_type=3 (AUX_SCAN_RSP)
    auto raw36 = make_nrf_payload(0x17, 36, 70, 0x8E89BED6u, false, 0, 0x47, body);
    CHECK(nrf51822_decode_frame(raw36.data(), raw36.size(), d));
    CHECK(d.monitor_channel == 38);
    CHECK(d.freq_khz == 2478000);
    // aux_type=3 -> bits 13:12 = 0x3000
    CHECK(read_u16le(d.btle_rf_frame, 8) == (0x4c93 | 0x3000));
}

static void test_coded_phy_ci_and_s1_offset() {
    std::vector<uint8_t> body = {
        0x09, 0x09,
        0x66, 0x55, 0x44, 0x33, 0x22, 0x11,
        0x01, 0x50,                         // SID=5
        0x06, 0x09, 'C', 'O', 'D', 'E', 'D',
    };
    // flags: CRC ok (bit0=1), aux_type=0 (bits2:1=0), PHY=2 LE Coded (bits6:4=2) -> 0x21
    auto raw = make_nrf_payload(0x21, 15, 75, 0x8E89BED6u, true, 0x00 /* S=8 */, 0x47, body);
    nrf51822_decoded_frame d;
    CHECK(nrf51822_decode_frame(raw.data(), raw.size(), d));
    CHECK(d.monitor_channel == 17);         // ch 15 >= 11 -> 15 + 2 = 17
    CHECK(d.freq_khz == 2436000);
    CHECK(d.phy == 2);
    // flags: 0x0c13 | pdu_type=1 (0x0080) | phy=2 (0x8000) = 0x8c93
    CHECK(read_u16le(d.btle_rf_frame, 8) == 0x8c93);
    // DLT 256 payload keeps 1-byte CI at offset 4 after AA: 10 + 4 + 1 + 2 + 17 + 3 = 37
    CHECK(d.btle_rf_frame.size() == 37);
    CHECK(static_cast<uint8_t>(d.btle_rf_frame[14]) == 0x00); // CI byte
    CHECK(static_cast<uint8_t>(d.btle_rf_frame[15]) == 0x47); // PDU hdr (S1 stripped at offset 17)
    CHECK(static_cast<uint8_t>(d.btle_rf_frame[16]) == 17);   // PDU len

    // Strip CI for DLT 251 (as datasource_nrf_51822 and kis_dlt_btle_radio do) and parse
    std::string decap;
    decap.append(d.btle_rf_frame.data() + 10, 4);
    decap.append(d.btle_rf_frame.data() + 15, d.btle_rf_frame.size() - 15);
    bluetooth_btle btle;
    CHECK(parse_ll(decap.data(), decap.size(), btle));
    CHECK(btle.is_extended());
    CHECK(btle.advertising_address().mac_to_string() == "11:22:33:44:55:66");
    CHECK(btle.has_adv_sid() && btle.adv_sid() == 5);
    CHECK(btle.advertised_data()->size() == 1);
    CHECK((*btle.advertised_data())[0]->data() == "CODED");
}

static void test_bad_crc_data_and_malformed() {
    const std::vector<uint8_t> body = { 0x01, 0x02, 0x03, 0x04 };

    // Bad CRC on primary advertising channel: valid DLT 256 frame with crc_valid=0
    auto bad_crc = make_nrf_payload(0x00, 37, 80, 0x8E89BED6u, false, 0, 0x40, body);
    nrf51822_decoded_frame d;
    CHECK(nrf51822_decode_frame(bad_crc.data(), bad_crc.size(), d));
    CHECK(!d.crc_ok);
    CHECK(read_u16le(d.btle_rf_frame, 8) == 0x0413); // crc_checked set, crc_valid clear

    // Encrypted Data PDU C->P with valid MIC (flags: crc=1, dir=1, enc=1, mic=1 -> 0x0F)
    auto data_pkt = make_nrf_payload(0x0F, 10, 55, 0x12345678u, false, 0, 0x01, body);
    CHECK(nrf51822_decode_frame(data_pkt.data(), data_pkt.size(), d));
    CHECK(d.monitor_channel == 11);         // ch 10 -> 10 + 1 = 11
    CHECK(d.freq_khz == 2424000);
    // pdu_type=2 (0x0100) | mic_chk (0x1000) | mic_ok (0x2000) | 0x0c13 = 0x3d13
    CHECK(read_u16le(d.btle_rf_frame, 8) == 0x3d13);

    // RSSI > 127 clamps cleanly to -127
    auto high_rssi = make_nrf_payload(0x01, 37, 200, 0x8E89BED6u, false, 0, 0x40, body);
    CHECK(nrf51822_decode_frame(high_rssi.data(), high_rssi.size(), d));
    CHECK(d.rssi == -127);

    // Malformed cases
    CHECK(!nrf51822_decode_frame(nullptr, 0, d));
    CHECK(!nrf51822_decode_frame(bad_crc.data(), 9, d));   // too short for meta
    CHECK(!nrf51822_decode_frame(bad_crc.data(), 16, d));  // truncated at S1 padding
    auto bad_hdr = bad_crc;
    bad_hdr[0] = 9;
    CHECK(!nrf51822_decode_frame(bad_hdr.data(), bad_hdr.size(), d));
    auto bad_chan = bad_crc;
    bad_chan[2] = 40;
    CHECK(!nrf51822_decode_frame(bad_chan.data(), bad_chan.size(), d));
}

int main() {
    test_primary_1m();
    test_secondary_2m_oversized_aux_adv_ind();
    test_coded_phy_ci_and_s1_offset();
    test_bad_crc_data_and_malformed();

    if (failures) {
        fprintf(stderr, "nrf51822 decode_test: %d failure(s)\n", failures);
        return 1;
    }

    printf("nrf51822 decode_test: ok\n");
    return 0;
}
