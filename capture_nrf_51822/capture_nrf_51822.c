#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <termios.h>
#include <unistd.h>
#include <sys/ioctl.h>

#include "../capture_framework.h"
#include "../config.h"
#include "../device_open.h"
#include "nrf_51822.h"

#define BUFFER_SIZE 256

#ifndef CRTSCTS
#define CRTSCTS 020000000000 /*should be defined but isn't with the C99*/
#endif

/* Unique instance data passed around by capframework */
typedef struct {
    pthread_mutex_t serial_mutex;

    struct termios oldtio, newtio;

    int fd;

    char *name;
    char *interface;

    speed_t baudrate;

    bool auxadv;
    bool scan_rsp;
    bool coded;
    uint16_t tx_pkt_counter;

    // we will keep a counter of empty length packets
    unsigned int error_ctr;
    unsigned int ping_ctr;

    kis_capture_handler_t *caph;
} local_nrf_t;

int get_baud(int baud) {
    switch (baud) {
        case 9600:
            return B9600;
        case 19200:
            return B19200;
        case 38400:
            return B38400;
        case 57600:
            return B57600;
        case 115200:
            return B115200;
        case 230400:
            return B230400;
        case 460800:
            return B460800;
        case 500000:
            return B500000;
        case 576000:
            return B576000;
        case 921600:
            return B921600;
        case 1000000:
            return B1000000;
        case 1152000:
            return B1152000;
        case 1500000:
            return B1500000;
        case 2000000:
            return B2000000;
        case 2500000:
            return B2500000;
        case 3000000:
            return B3000000;
        case 3500000:
            return B3500000;
        case 4000000:
            return B4000000;
        default:
            return -1;
    }
}

/* A decimal baudrate= value up to the highest rate get_baud() knows; signs,
 * trailing junk and values that would wrap are -1; spaces around it are
 * skipped */
static int parse_baud(const char *str) {
    char *end;
    long v;

    if (str == NULL)
        return -1;

    str += strspn(str, " \t\r\n");

    if (str[0] < '0' || str[0] > '9')
        return -1;

    errno = 0;
    v = strtol(str, &end, 10);
    end += strspn(end, " \t\r\n");

    if (errno != 0 || *end != '\0' || v <= 0 || v > 4000000)
        return -1;

    return (int) v;
}

/* Parse an optional boolean flag (true/false, case-insensitive). Returns 1 if
 * valid (writing the parsed value or dfl when absent), or -1 on invalid text. */
static int parse_bool_flag(char *definition, const char *flag, bool dfl, bool *out) {
    char *placeholder = NULL;
    int len;

    *out = dfl;

    len = cf_find_flag(&placeholder, flag, definition);
    if (len < 0)
        return 1;
    if (len == 0)
        return placeholder == NULL ? 1 : -1;

    if (len == 4 && strncasecmp(placeholder, "true", 4) == 0) {
        *out = true;
        return 1;
    }

    if (len == 5 && strncasecmp(placeholder, "false", 5) == 0) {
        *out = false;
        return 1;
    }

    return -1;
}

/* Encode and write a host-to-sniffer UART command in SLIP framing.
 * Caller must hold localnrf->serial_mutex. */
static int nrf_write_cmd_locked(local_nrf_t *localnrf, uint8_t id,
        const uint8_t *payload, uint8_t payload_len) {
    uint8_t raw[NRF_HEADER_LEN + 32];
    uint8_t slip[2 * sizeof(raw) + 2];
    size_t raw_len, out = 0, off = 0;

    if (payload_len > 32)
        return -1;

    /* Host->sniffer commands use the protocol v1 header layout across all
     * Nordic sniffer firmware versions */
    raw[0] = NRF_HEADER_LEN;
    raw[1] = payload_len;
    raw[2] = 0x01;
    raw[3] = (uint8_t) (localnrf->tx_pkt_counter & 0xFF);
    raw[4] = (uint8_t) ((localnrf->tx_pkt_counter >> 8) & 0xFF);
    raw[5] = id;

    if (payload_len > 0)
        memcpy(raw + NRF_HEADER_LEN, payload, payload_len);

    localnrf->tx_pkt_counter++;
    raw_len = NRF_HEADER_LEN + payload_len;

    slip[out++] = SLIP_START;
    for (size_t i = 0; i < raw_len; i++) {
        uint8_t b = raw[i];
        if (b == SLIP_START) {
            slip[out++] = SLIP_ESC;
            slip[out++] = SLIP_ESC_START;
        } else if (b == SLIP_END) {
            slip[out++] = SLIP_ESC;
            slip[out++] = SLIP_ESC_END;
        } else if (b == SLIP_ESC) {
            slip[out++] = SLIP_ESC;
            slip[out++] = SLIP_ESC_ESC;
        } else {
            slip[out++] = b;
        }
    }
    slip[out++] = SLIP_END;

    while (off < out) {
        ssize_t w = write(localnrf->fd, slip + off, out - off);
        if (w < 0 && errno == EINTR)
            continue;
        if (w == 0) {
            errno = EIO;
            return -1;
        }
        if (w < 0)
            return -1;
        off += (size_t) w;
    }

    return 0;
}

bool ping_check(kis_capture_handler_t *caph) {
    local_nrf_t *localnrf = (local_nrf_t *) caph->userdata;
    uint8_t buf[BUFFER_SIZE - 1];
    uint16_t ctr = 0;
    ssize_t res = 0;
    bool found = false;
    pthread_mutex_lock(&(localnrf->serial_mutex));

    /* lets flush the buffer */
    tcflush(localnrf->fd, TCIOFLUSH);
    if (nrf_write_cmd_locked(localnrf, PING_REQ, NULL, 0) == 0) {
        /* looking for a response */
        while (ctr < 5000) {
            usleep(25);
            memset(buf, 0x00, sizeof(buf));
            res = read(localnrf->fd, buf, sizeof(buf));
            /* currently if we get something back that is fine and continue */
            if (res > 0) {
                found = true;
                break;
            }
            ctr++;
        }
    }
    pthread_mutex_unlock(&(localnrf->serial_mutex));
    return found;
}

int nrf_receive_payload(
    kis_capture_handler_t *caph, uint8_t *rx_buf, size_t rx_max) {
    local_nrf_t *localnrf = (local_nrf_t *) caph->userdata;

    int actual_len = 0;

    pthread_mutex_lock(&(localnrf->serial_mutex));
    actual_len = read(localnrf->fd, rx_buf, rx_max);
    pthread_mutex_unlock(&(localnrf->serial_mutex));

    if (actual_len == 0) {
        localnrf->error_ctr++;
        if (localnrf->error_ctr > 1000000) {
            // try to send a ping packet to verify we are actually talking to
            // the correct device
            if (ping_check(caph)) {
                localnrf->error_ctr = 0;
                localnrf->ping_ctr = 0;
            } else {
                // we have an error, or possibly the incorrect serial port
                localnrf->ping_ctr++;
                if (localnrf->ping_ctr > 1000000) {
                    return -1;
                }
            }
        }
    } else {
        localnrf->error_ctr = 0;
        localnrf->ping_ctr = 0;
    }

    return actual_len;
}

int probe_callback(kis_capture_handler_t *caph, uint32_t seqno,
    char *definition, char *msg, char **uuid,
    cf_params_interface_t **ret_interface,
    cf_params_spectrum_t **ret_spectrum) {
    char *placeholder = NULL;
    int placeholder_len;
    char *interface;
    char errstr[STATUS_MAX];
    char *device = NULL;

    *ret_spectrum = NULL;
    *ret_interface = cf_params_interface_new();

    if ((placeholder_len = cf_parse_interface(&placeholder, definition)) <= 0) {
        snprintf(msg, STATUS_MAX, "Unable to find interface in definition");
        return 0;
    }

    interface = strndup(placeholder, placeholder_len);
    if (interface == NULL) {
        snprintf(msg, STATUS_MAX, "Out of memory");
        return -1;
    }

    /* Look for the interface type */
    if (strstr(interface, "nrf51822") != interface) {
        snprintf(msg, STATUS_MAX, "Expected nrf51822 interface, skipping");
        free(interface);
        return 0;
    }

    free(interface);

    if ((placeholder_len = cf_find_flag(&placeholder, "device", definition)) > 0) {
        device = strndup(placeholder, placeholder_len);
        if (device == NULL) {
            snprintf(msg, STATUS_MAX, "Out of memory");
            return -1;
        }
    } else {
        snprintf(msg, STATUS_MAX, "Expected device= path to serial device in definition");
        return 0;
    }

    /* Make a spoofed, but consistent, UUID based on the adler32 of the
     * interface name and the serial device */
    if ((placeholder_len = cf_find_flag(&placeholder, "uuid", definition)) > 0) {
        *uuid = strndup(placeholder, placeholder_len);
    } else {
        snprintf(errstr, STATUS_MAX, "%08X-0000-0000-0000-%012X",
            adler32_csum((unsigned char *) "kismet_cap_nrf_51822",
                strlen("kismet_cap_nrf_51822")) &
                0xFFFFFFFF,
            adler32_csum((unsigned char *) device, strlen(device)));
        *uuid = strdup(errstr);
    }

    free(device);

    if (*uuid == NULL) {
        snprintf(msg, STATUS_MAX, "Out of memory");
        return -1;
    }

    /* TI CC 2540 supports 37-39; the framework frees the list after the probe,
     * as far as channels_len */
    if (((*ret_interface)->channels = (char **) calloc(3, sizeof(char *))) == NULL) {
        snprintf(msg, STATUS_MAX, "Out of memory");
        return -1;
    }

    for (int i = 37; i < 40; i++) {
        char chstr[4];
        snprintf(chstr, 4, "%d", i);
        if (((*ret_interface)->channels[i - 37] = strdup(chstr)) == NULL) {
            snprintf(msg, STATUS_MAX, "Out of memory");
            return -1;
        }
        (*ret_interface)->channels_len++;
    }

    return 1;
}

int open_callback(kis_capture_handler_t *caph, uint32_t seqno, char *definition,
    char *msg, uint32_t *dlt, char **uuid,
    cf_params_interface_t **ret_interface,
    cf_params_spectrum_t **ret_spectrum) {
    char *placeholder;
    int placeholder_len;
    char *device = NULL;
    char errstr[STATUS_MAX];

    char *localbaudratestr = NULL;
    int localbaudrate;
    int b;

    local_nrf_t *localnrf = (local_nrf_t *) caph->userdata;

    if ((placeholder_len = cf_parse_interface(&placeholder, definition)) <= 0) {
        snprintf(msg, STATUS_MAX, "Unable to find interface in definition");
        return -1;
    }

    if ((localnrf->interface = strndup(placeholder, placeholder_len)) == NULL) {
        snprintf(msg, STATUS_MAX, "Out of memory");
        return -1;
    }

    if ((placeholder_len = cf_find_flag(&placeholder, "name", definition)) >
        0) {
        localnrf->name = strndup(placeholder, placeholder_len);
    } else {
        localnrf->name = strdup(localnrf->interface);
    }

    if (localnrf->name == NULL) {
        snprintf(msg, STATUS_MAX, "Out of memory");
        return -1;
    }

    if ((placeholder_len = cf_find_flag(&placeholder, "device", definition)) >
        0) {
        device = strndup(placeholder, placeholder_len);

        if (device == NULL) {
            snprintf(msg, STATUS_MAX, "%s out of memory", localnrf->name);
            return -1;
        }
    } else {
        snprintf(msg, STATUS_MAX,
            "%s expected device= path to serial device in definition",
            localnrf->name);
        return -1;
    }

    // try and find the baudrate
    if ((placeholder_len = cf_find_flag(&placeholder, "baudrate", definition)) >
        0) {
        localbaudratestr = strndup(placeholder, placeholder_len);

        if (localbaudratestr == NULL) {
            snprintf(msg, STATUS_MAX,
                "nrf51822 could not parse baudrate= option provided in source "
                "definition");
            free(device);
            return -1;
        }

        localbaudrate = parse_baud(localbaudratestr);
        free(localbaudratestr);

        if (localbaudrate < 0) {
            snprintf(msg, STATUS_MAX,
                "nrf51822 invalid baudrate= value in source definition");
            free(device);
            return -1;
        }

        b = get_baud(localbaudrate);

        if (b < 0) {
            snprintf(msg, STATUS_MAX,
                "nrf51822 unsupported baudrate=%d in source definition",
                localbaudrate);
            free(device);
            return -1;
        }

        localnrf->baudrate = (speed_t) b;
    } else {
        localnrf->baudrate = D_BAUDRATE;
    }

    if (parse_bool_flag(definition, "auxadv", false, &localnrf->auxadv) < 0) {
        snprintf(msg, STATUS_MAX,
            "nrf51822 invalid auxadv= value in source definition (expected true or false)");
        free(device);
        return -1;
    }

    if (parse_bool_flag(definition, "scan_rsp", false, &localnrf->scan_rsp) < 0) {
        snprintf(msg, STATUS_MAX,
            "nrf51822 invalid scan_rsp= value in source definition (expected true or false)");
        free(device);
        return -1;
    }

    if (parse_bool_flag(definition, "coded", false, &localnrf->coded) < 0) {
        snprintf(msg, STATUS_MAX,
            "nrf51822 invalid coded= value in source definition (expected true or false)");
        free(device);
        return -1;
    }

    /* Make a spoofed, but consistent, UUID based on the adler32 of the
     * interface name and the serial device */

    if ((placeholder_len = cf_find_flag(&placeholder, "uuid", definition)) >
        0) {
        *uuid = strndup(placeholder, placeholder_len);
    } else {
        snprintf(errstr, STATUS_MAX, "%08X-0000-0000-0000-%012X",
            adler32_csum((unsigned char *) "kismet_cap_nrf_51822",
                strlen("kismet_cap_nrf_51822")) &
                0xFFFFFFFF,
            adler32_csum((unsigned char *) device, strlen(device)));
        *uuid = strdup(errstr);
    }

    if (*uuid == NULL) {
        snprintf(msg, STATUS_MAX, "%s out of memory", localnrf->name);
        free(device);
        return -1;
    }

	pthread_mutex_lock(&localnrf->serial_mutex);

    localnrf->fd = cf_open_device(device, O_RDWR, CF_DEVICE_TTY, errstr, STATUS_MAX);

    if (localnrf->fd < 0) {
        snprintf(msg, STATUS_MAX, "%s failed to open serial device - %s",
            localnrf->name, errstr);
        pthread_mutex_unlock(&(localnrf->serial_mutex));
        free(device);
        return -1;
    }

    free(device);

    /* Root was needed only for the open */
    if (cf_drop_to_real_ids() < 0) {
        snprintf(msg, STATUS_MAX, "%s could not drop root privileges", localnrf->name);
        close(localnrf->fd);
        localnrf->fd = -1;
        pthread_mutex_unlock(&(localnrf->serial_mutex));
        return -1;
    }

    tcgetattr(localnrf->fd, &localnrf->oldtio); /* save current serial port settings */
	localnrf->newtio = localnrf->oldtio;

	cfmakeraw(&localnrf->newtio);

	cfsetispeed(&localnrf->newtio, localnrf->baudrate);
	cfsetospeed(&localnrf->newtio, localnrf->baudrate);

	localnrf->newtio.c_cflag |= (CLOCAL | CREAD | CS8);
	localnrf->newtio.c_cflag &= ~(PARENB | PARODD | CSTOPB | CRTSCTS);

	localnrf->newtio.c_iflag |= IGNPAR;

	/* short read timeout, no minimum */
	localnrf->newtio.c_cc[VMIN] = 0;
	localnrf->newtio.c_cc[VTIME] = 1;

	if (tcsetattr(localnrf->fd, TCSANOW, &localnrf->newtio) < 0) {
		snprintf(msg, STATUS_MAX, "%s tcsetattr failed - %s",
				localnrf->name, strerror(errno));
		close(localnrf->fd);
		localnrf->fd = -1;
		pthread_mutex_unlock(&(localnrf->serial_mutex));
		return -1;
	}

	int mctrl = 0;
	if (ioctl(localnrf->fd, TIOCMGET, &mctrl) == 0) {
		mctrl |= TIOCM_RTS | TIOCM_DTR;
		ioctl(localnrf->fd, TIOCMSET, &mctrl);
	}

	tcflush(localnrf->fd, TCIFLUSH);

	uint8_t scan_flags = 0;
	if (localnrf->scan_rsp)
		scan_flags |= NRF_SCAN_FIND_SCAN_RSP;
	if (localnrf->auxadv)
		scan_flags |= NRF_SCAN_FIND_AUX;
	if (localnrf->coded)
		scan_flags |= NRF_SCAN_CODED;

	if (nrf_write_cmd_locked(localnrf, REQ_SCAN_CONT, &scan_flags, 1) < 0) {
		snprintf(msg, STATUS_MAX, "%s failed to send scan command - %s",
				localnrf->name, strerror(errno));
		close(localnrf->fd);
		localnrf->fd = -1;
		pthread_mutex_unlock(&(localnrf->serial_mutex));
		return -1;
	}

	pthread_mutex_unlock(&(localnrf->serial_mutex));

    return 1;
}

/* Hand one decoded frame (sniffer header and payload) to the data source.  Returns
 * false if the capture is shutting down. */
static bool nrf_send_frame(kis_capture_handler_t *caph, uint8_t *frame, size_t frame_len) {
    unsigned int hdr_len;
    unsigned int pld_len;
    int r;

    if (frame_len < NRF_HEADER_LEN)
        return true;

    /* check the protocol version */
    if (frame[NRF_PROTOVER_POS] == 0x01) {
        hdr_len = frame[0];
        pld_len = frame[1];
    } else if (frame[NRF_PROTOVER_POS] == 0x02 || frame[NRF_PROTOVER_POS] == 0x03) {
        hdr_len = NRF_HEADER_LEN;
        pld_len = frame[0] | (frame[1] << 8);
    } else {
        return true;
    }

    /* check the packet_type from the header */
    if (frame[NRF_ID_POS] != EVENT_PACKET_DATA &&
            !(frame[NRF_PROTOVER_POS] == 0x03 && frame[NRF_ID_POS] == EVENT_PACKET_ADVERTISING))
        return true;

    /* the payload length has to match the decoded frame */
    if (hdr_len < NRF_HEADER_LEN || pld_len == 0 || hdr_len + pld_len != frame_len)
        return true;

    while (1) {
        struct timeval tv;

        gettimeofday(&tv, NULL);

        if ((r = cf_send_data(caph, NULL, 0,
                        NULL, NULL, tv, 0,
                        pld_len, pld_len, frame + hdr_len)) < 0) {
            cf_send_error(caph, 0, "unable to send DATA frame");
            cf_handler_spindown(caph);
            return false;
        } else if (r == 0) {
            cf_handler_wait_ringbuffer(caph);
            continue;
        }

        return true;
    }
}

/* Run a standard glib mainloop inside the capture thread */
void capture_thread(kis_capture_handler_t *caph) {
    local_nrf_t *localnrf = (local_nrf_t *) caph->userdata;

    uint8_t buf[BUFFER_SIZE];
    int buf_rx_len = 0;

    /* The sniffer sends SLIP frames: SLIP_START, the frame with SLIP_START, SLIP_END and
     * SLIP_ESC escaped as SLIP_ESC + byte + 1, SLIP_END.  A frame can span reads, and a
     * read can hold several frames, so the decoder keeps its state across reads. */
    uint8_t frame[NRF_MAX_FRAME];
    size_t frame_len = 0;
    bool in_frame = false;
    bool escaped = false;
    bool overflow = false;

    while (1) {
        if (atomic_load(&caph->spindown)) {
            /* set the port back to normal */
            tcsetattr(localnrf->fd, TCSANOW, &localnrf->oldtio);
            break;
        }

        buf_rx_len = nrf_receive_payload(caph, buf, BUFFER_SIZE);

        if (buf_rx_len < 0) {
            cf_send_error(caph, 0, "nrf51822 device not responding");
            cf_handler_spindown(caph);
            break;
        }

        for (int xp = 0; xp < buf_rx_len; xp++) {
            uint8_t b = buf[xp];

            if (b == SLIP_START) {
                /* a start always begins a new frame, even inside a broken one */
                in_frame = true;
                escaped = false;
                overflow = false;
                frame_len = 0;
                continue;
            }

            if (!in_frame)
                continue;

            if (b == SLIP_END) {
                in_frame = false;

                /* stop at a failed send; the loop sees the spindown */
                if (!escaped && !overflow && !nrf_send_frame(caph, frame, frame_len))
                    break;

                continue;
            }

            if (escaped) {
                escaped = false;

                if (b == SLIP_ESC_START) {
                    b = SLIP_START;
                } else if (b == SLIP_ESC_END) {
                    b = SLIP_END;
                } else if (b == SLIP_ESC_ESC) {
                    b = SLIP_ESC;
                } else {
                    /* invalid escape; drop the frame */
                    in_frame = false;
                    continue;
                }
            } else if (b == SLIP_ESC) {
                escaped = true;
                continue;
            }

            if (frame_len < sizeof(frame))
                frame[frame_len++] = b;
            else
                overflow = true;
        }
    }
    cf_handler_spindown(caph);
}

int main(int argc, char *argv[]) {
    local_nrf_t localnrf = {
        .caph = NULL,
        .name = NULL,
        .interface = NULL,
        .fd = -1,
    };

    kis_capture_handler_t *caph = cf_handler_init("nrf51822");

    if (caph == NULL) {
        fprintf(stderr,
            "FATAL: Could not allocate basic handler data, your system "
            "is very low on RAM or something is wrong.\n");
        return -1;
    }

    localnrf.caph = caph;

    /* Set the local data ptr */
    cf_handler_set_userdata(caph, &localnrf);

    /* Set the callback for opening  */
    cf_handler_set_open_cb(caph, open_callback);

    /* Set the callback for probing an interface */
    /**/ cf_handler_set_probe_cb(caph, probe_callback); /**/

    /* Set the list callback */
    /* cf_handler_set_listdevices_cb(caph, list_callback); */

    /* Channel callbacks */
    /* cf_handler_set_chantranslate_cb(caph, chantranslate_callback); */
    /* cf_handler_set_chancontrol_cb(caph, chancontrol_callback); */

    /* Set the capture thread */
    cf_handler_set_capture_cb(caph, capture_thread);

    int r = cf_handler_parse_opts(caph, argc, argv);
    if (r == 0) {
        return 0;
    } else if (r < 0) {
        cf_print_help(caph, argv[0]);
        return -1;
    }

    /* Support remote capture by launching the remote loop */
    cf_handler_remote_capture(caph);

    /* Jail our ns */
    cf_jail_filesystem(caph);

    /* Strip our privs */
    cf_drop_most_caps(caph);

    /* So the capture threads lose their capabilities too when the open drops root */
    if (cf_clear_keepcaps() < 0) {
        fprintf(stderr, "FATAL: could not clear keep-caps: %s\n", strerror(errno));
        return -1;
    }

    cf_handler_loop(caph);

    cf_handler_shutdown(caph);

    return 0;
}
