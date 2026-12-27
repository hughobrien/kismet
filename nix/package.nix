{
  lib,
  stdenv,
  autoreconfHook,
  elfutils,
  glib,
  libbladeRF,
  libbtbb,
  libcap,
  libnl,
  libpcap,
  libusb1,
  libwebsockets,
  lm_sensors,
  mosquitto,
  networkmanager,
  openssl,
  pcre2,
  pkg-config,
  rtl-sdr-blog,
  sqlite,
  ubertooth,
  xz,
  zlib,
  zstd,
  captureToolsOnly ? false,
  withNetworkManager ? false,
  withSensors ? true,
  rev ? "nix",
  versionDate ? "1970-01-01",
  buildDate ? "1970-01-01T00:00:00Z",
}:

let
  enableSensors = !captureToolsOnly && withSensors;
in
stdenv.mkDerivation (
  {
    pname = if captureToolsOnly then "kismet-capture" else "kismet";
    version = "unstable-${versionDate}";

    src = lib.fileset.toSource {
      root = ../.;
      fileset = lib.fileset.difference ../. (
        lib.fileset.unions [
          (lib.fileset.maybeMissing ../flake.nix)
          (lib.fileset.maybeMissing ../flake.lock)
          (lib.fileset.maybeMissing ../nix)
        ]
      );
    };

    strictDeps = true;

    nativeBuildInputs = [
      autoreconfHook
      pkg-config
    ];

    buildInputs = [
      libbladeRF
      libbtbb
      libcap
      libnl
      libpcap
      libusb1
      libwebsockets
      openssl # included by libwebsockets.h
      rtl-sdr-blog
      sqlite
      ubertooth
      xz
      zlib
      zstd
    ]
    ++ lib.optionals (!captureToolsOnly) [
      elfutils
      mosquitto
      pcre2
    ]
    ++ lib.optionals enableSensors [
      lm_sensors
    ]
    ++ lib.optionals withNetworkManager [
      networkmanager
      glib
    ];

    configureFlags = [
      (lib.enableFeature captureToolsOnly "capture-tools-only")
      "--enable-bladerf"
      "--enable-wifi-coconut"
      (lib.enableFeature withNetworkManager "libnm")
      (lib.enableFeature enableSensors "lmsensors")
    ]
    ++ lib.optional captureToolsOnly "--disable-mosquitto"
    ++ lib.optional (!captureToolsOnly) "--enable-require-pcre2";

    postConfigure = ''
      sed -e 's/-o $(INSTUSR)//' \
          -e 's/-g $(INSTGRP)//' \
          -i Makefile
      ./tools/mkversion.sh ${lib.escapeShellArg buildDate} ${lib.escapeShellArg versionDate} ${lib.escapeShellArg rev}
    '';

    # Drop vendored redistributable firmware blobs (userspace-wifi/mm8108/coconut);
    # NixOS provides system firmware via /sys/module/firmware_class/parameters/path.
    postInstall = lib.optionalString (!captureToolsOnly) ''
      rm -rf "$out/share/kismet/firmware"
      if [ -f "$out/share/kismet/zigbee900/zigbee900_live_rx.py" ]; then
        chmod +x "$out/share/kismet/zigbee900/zigbee900_live_rx.py"
      fi
    '';

    enableParallelBuilding = true;

    passthru.fromKismetFlake = true;

    meta = {
      description =
        if captureToolsOnly then
          "Kismet remote capture helpers"
        else
          "Wireless network and device detector, sniffer, wardriving tool, and WIDS framework";
      homepage = "https://www.kismetwireless.net/";
      license = lib.licenses.gpl2Plus;
      platforms = lib.platforms.linux;
    }
    // lib.optionalAttrs (!captureToolsOnly) {
      mainProgram = "kismet";
    };
  }
  // lib.optionalAttrs captureToolsOnly {
    installPhase = ''
      runHook preInstall
      mkdir -p "$out/bin"
      bins=$(make -s -f Makefile -f - print-ds-bins <<'EOF'
      print-ds-bins:
      	@echo $(DATASOURCE_BINS) $(USBSERIAL_BINS)
      EOF
      )
      for b in $bins; do
        install -m 555 "$b" "$out/bin/$(basename "$b")"
      done
      if [ -x capture_userspace_usb_wifi/kismet_cap_usbwifi_modeswitch ]; then
        install -m 555 capture_userspace_usb_wifi/kismet_cap_usbwifi_modeswitch "$out/bin/kismet_cap_usbwifi_modeswitch"
      fi
      if [ -f capture_sdr_zigbee900/zigbee900_live_rx.py ]; then
        install -Dm755 capture_sdr_zigbee900/zigbee900_live_rx.py "$out/share/kismet/zigbee900/zigbee900_live_rx.py"
      fi
      runHook postInstall
    '';
  }
)
