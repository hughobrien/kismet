{
  lib,
  stdenv,
  autoreconfHook,
  elfutils,
  glib,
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
  protobuf,
  rtl-sdr-blog,
  sqlite,
  xz,
  zlib,
  zstd,
  captureToolsOnly ? false,
  withNetworkManager ? false,
  withSensors ? true,
  withProtobuf ? false,
  rev ? "nix",
  versionDate ? "1970-01-01",
  buildDate ? "1970-01-01T00:00:00Z",
}:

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
    ]
    ++ lib.optionals withProtobuf [
      protobuf
    ];

    buildInputs = [
      libcap
      libnl
      libpcap
      libusb1
      libwebsockets
      openssl
      rtl-sdr-blog
      sqlite
      xz
      zlib
      zstd
    ]
    ++ lib.optionals (!captureToolsOnly) [
      elfutils
      mosquitto
      pcre2
    ]
    ++ lib.optionals (!captureToolsOnly && withSensors) [
      lm_sensors
    ]
    ++ lib.optionals withNetworkManager [
      networkmanager
      glib
    ]
    ++ lib.optionals withProtobuf [
      protobuf
    ];

    configureFlags = [
      (lib.enableFeature captureToolsOnly "capture-tools-only")
      (lib.enableFeature withNetworkManager "libnm")
      (lib.enableFeature (!captureToolsOnly && withSensors) "lmsensors")
      (lib.enableFeature withProtobuf "protobuf")
    ]
    ++ lib.optional captureToolsOnly "--disable-mosquitto"
    ++ lib.optional (!captureToolsOnly) "--enable-require-pcre2";

    postConfigure = ''
      sed -e 's/-o $(INSTUSR)//' \
          -e 's/-g $(INSTGRP)//' \
          -i Makefile
      ./tools/mkversion.sh ${lib.escapeShellArg buildDate} ${lib.escapeShellArg versionDate} ${lib.escapeShellArg rev}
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
        mkdir -p "$out/share/kismet/firmware"
        for f in mediatek rtw88 rtw89 mt7662.bin mt7662_rom_patch.bin; do
          cp -R "capture_userspace_usb_wifi/userspace-wifi/firmware/$f" "$out/share/kismet/firmware/"
        done
      fi
      if [ -x capture_morse_mm8108_usb_halow/kismet_cap_mm8108_halow ]; then
        mkdir -p "$out/share/kismet/firmware/morse"
        cp -R capture_userspace_usb_wifi/userspace-wifi/firmware/morse/* "$out/share/kismet/firmware/morse/"
      fi
      runHook postInstall
    '';
  }
)
