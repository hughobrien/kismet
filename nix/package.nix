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
  withNetworkManager ? false,
  withSensors ? false,
  withProtobuf ? false,
  rev ? "nix",
  versionDate ? "2026-12-0",
  buildDate ? "1970-01-01T00:00:00Z",
}:

stdenv.mkDerivation {
  pname = "kismet";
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
    elfutils
    libcap
    libnl
    libpcap
    libusb1
    libwebsockets
    mosquitto
    openssl
    pcre2
    rtl-sdr-blog
    sqlite
    xz
    zlib
    zstd
  ]
  ++ lib.optionals withNetworkManager [
    networkmanager
    glib
  ]
  ++ lib.optionals withSensors [
    lm_sensors
  ]
  ++ lib.optionals withProtobuf [
    protobuf
  ];

  configureFlags = [
    (lib.enableFeature withNetworkManager "libnm")
    (lib.enableFeature withSensors "lmsensors")
    (lib.enableFeature withProtobuf "protobuf")
  ];

  postConfigure = ''
    sed -e 's/-o $(INSTUSR)//' \
        -e 's/-g $(INSTGRP)//' \
        -e 's/-g $(MANGRP)//' \
        -e 's/-g $(SUIDGROUP)//' \
        -i Makefile
    ./tools/mkversion.sh ${lib.escapeShellArg buildDate} ${lib.escapeShellArg versionDate} ${lib.escapeShellArg rev}
  '';

  enableParallelBuilding = true;

  meta = {
    description = "Wireless network and device detector, sniffer, wardriving tool, and WIDS framework";
    homepage = "https://www.kismetwireless.net/";
    license = lib.licenses.gpl3Plus;
    platforms = lib.platforms.linux;
    mainProgram = "kismet";
  };
}
