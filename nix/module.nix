{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.kismet;

  scalarType = lib.types.oneOf [
    lib.types.bool
    lib.types.int
    lib.types.float
    lib.types.str
    lib.types.path
  ];

  settingsValueType = lib.types.nullOr (
    lib.types.oneOf [
      scalarType
      (lib.types.listOf scalarType)
      (lib.types.attrsOf settingsValueType)
    ]
  );

  formatScalar =
    v:
    if lib.isBool v then
      lib.boolToString v
    else if lib.isInt v then
      toString v
    else if lib.isFloat v then
      builtins.toJSON v
    else
      "${v}";

  isNestedAttrs = v: lib.isAttrs v && !(lib.isDerivation v) && !(v ? outPath);

  flattenAttrs =
    prefix: attrs:
    lib.concatMap (
      { name, value }:
      let
        fullKey =
          if name == "_" then
            prefix
          else if prefix == "" then
            name
          else
            "${prefix}.${name}";
      in
      if isNestedAttrs value then
        flattenAttrs fullKey value
      else
        let
          isAppend = lib.hasSuffix "+" fullKey;
          key = if isAppend then lib.removeSuffix "+" fullKey else fullKey;
        in
        [
          {
            inherit key value;
            lowerKey = lib.toLower key;
            op = if isAppend then "+=" else "=";
          }
        ]
    ) (lib.attrsToList attrs);

  leafEntries = flattenAttrs "" cfg.settings;

  leafMap = builtins.listToAttrs (
    map (e: {
      name = e.lowerKey;
      value = e;
    }) leafEntries
  );

  hasAnyKey = keys: builtins.any (k: leafMap ? ${k}) keys;

  getFirstValue =
    keys:
    let
      found = lib.findFirst (k: leafMap ? ${k}) null keys;
    in
    if found == null then null else leafMap.${found}.value;

  defaultLines =
    lib.optional (
      !hasAnyKey [
        "httpd.bind_address"
        "httpd_bind_address"
      ]
    ) "httpd.bind_address=127.0.0.1"
    ++ lib.optional (
      !hasAnyKey [
        "httpd.port"
        "httpd_port"
      ]
    ) "httpd.port=2501";

  settingLines = lib.concatMap (
    e:
    if e.value == null then
      [ ]
    else
      let
        vals = map formatScalar (if lib.isList e.value then e.value else [ e.value ]);
      in
      map (v: "${e.key}${e.op}${v}") vals
  ) leafEntries;

  # Kismet's configfile.cc breaks on EOF when the final line has no trailing '\n'.
  extraConfFile = pkgs.writeText "kismet_extra.conf" (cfg.extraConfig + "\n");

  overrideLines =
    lib.optional (cfg.extraConfig != "") "config.opt_override=${extraConfFile}"
    ++ map (f: "config.opt_override=${f}") cfg.overrideFiles
    ++ lib.optional (cfg.overrideDir != null) "config.opt_override_dir=${cfg.overrideDir}";

  siteConf = pkgs.writeText "kismet_site.conf" (
    lib.concatStringsSep "\n" (defaultLines ++ settingLines ++ overrideLines) + "\n"
  );

  etcDir = pkgs.runCommand "kismet-etc" { } ''
    shopt -s nullglob
    mkdir -p $out
    for f in ${cfg.package}/etc/*; do
      ln -s "$f" "$out/"
    done
    ln -sf ${siteConf} $out/kismet_site.conf
  '';

  rawHttpPort = getFirstValue [
    "httpd.port"
    "httpd_port"
  ];
  httpPort = if rawHttpPort == null then 2501 else rawHttpPort;

  rawSslEnabled = getFirstValue [
    "httpd.ssl.enabled"
    "httpd_ssl"
  ];
  sslEnabled = rawSslEnabled == true;

  rawSslPort = getFirstValue [
    "httpd.ssl.port"
    "httpd_ssl_port"
  ];
  sslPort = if rawSslPort == null then 2502 else rawSslPort;

  isValidPort = p: lib.isInt p && p >= 1 && p <= 65535;
  defaultDataDir = cfg.dataDir == "/var/lib/kismet";

  capabilities = [
    "CAP_NET_ADMIN"
    "CAP_NET_RAW"
  ];
in
{
  disabledModules = [ "services/networking/kismet.nix" ];

  options.services.kismet = {
    enable = lib.mkEnableOption "Kismet wireless monitoring service";

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.callPackage ./package.nix { };
      defaultText = lib.literalExpression "pkgs.callPackage ./package.nix { }";
      description = ''
        The Kismet package to use. Defaults to building from this flake
        against the system's `pkgs` (respecting `nixpkgs.overlays`).
      '';
    };

    user = lib.mkOption {
      type = lib.types.str;
      default = "kismet";
      description = "User account under which Kismet runs.";
    };

    group = lib.mkOption {
      type = lib.types.str;
      default = "kismet";
      description = "Group under which Kismet runs.";
    };

    dataDir = lib.mkOption {
      type = lib.types.path;
      default = "/var/lib/kismet";
      description = "Kismet home and working directory (`--homedir` / `%h`).";
    };

    openFirewall = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Open the firewall for `httpd.port` (default 2501) and, when
        `httpd.ssl.enabled` is true, `httpd.ssl.port` (default 2502).
      '';
    };

    overrideFiles = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Optional out-of-tree config files loaded via `config.opt_override=` after `settings` and `extraConfig`.";
    };

    overrideDir = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional directory of `*.conf` files loaded via `config.opt_override_dir=` after `overrideFiles`.";
    };

    settings = lib.mkOption {
      type = lib.types.attrsOf settingsValueType;
      default = { };
      description = ''
        Kismet configuration rendered into `kismet_site.conf`.
        Nested attribute sets flatten with `.`; `_` emits the parent key for
        tree-group roots (`kismet.source.<label> = { _ = "wlan0"; ... }`);
        lists emit repeated `key=val` lines; a trailing `+` emits `+=`;
        `null` omits the key. `httpd.bind_address` defaults to `127.0.0.1`
        and `httpd.port` defaults to `2501` unless set here.
      '';
    };

    extraConfig = lib.mkOption {
      type = lib.types.lines;
      default = "";
      description = ''
        Raw Kismet configuration loaded via `config.opt_override=` after
        `settings`. Plain `key=val` lines replace keys/groups from `settings`;
        use `key+=val` to append.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = !cfg.openFirewall || isValidPort httpPort;
        message = "services.kismet.openFirewall requires settings.httpd.port to be an integer TCP port (1-65535)";
      }
      {
        assertion = !cfg.openFirewall || !sslEnabled || isValidPort sslPort;
        message = "services.kismet.openFirewall requires settings.httpd.ssl.port to be an integer TCP port (1-65535) when httpd.ssl.enabled is true";
      }
    ];

    networking.firewall.allowedTCPPorts =
      lib.optionals (cfg.openFirewall && isValidPort httpPort) [ httpPort ]
      ++ lib.optionals (cfg.openFirewall && sslEnabled && isValidPort sslPort) [ sslPort ];

    systemd.tmpfiles.settings = lib.mkIf (!defaultDataDir) {
      "10-kismet".${cfg.dataDir}.d = {
        inherit (cfg) user group;
        mode = "0750";
      };
    };

    systemd.services.kismet = {
      description = "Kismet wireless monitoring service";
      wants = [ "basic.target" ];
      after = [
        "basic.target"
        "network.target"
      ];
      wantedBy = [ "multi-user.target" ];

      serviceConfig = {
        Type = "simple";
        ExecStart = lib.escapeShellArgs [
          "${cfg.package}/bin/kismet"
          "--homedir"
          cfg.dataDir
          "--confdir"
          "${etcDir}"
          "--datadir"
          "${cfg.package}/share"
          "--no-ncurses"
        ];
        WorkingDirectory = cfg.dataDir;
        Restart = "always";
        KillMode = "mixed";
        TimeoutStopSec = 30;
        User = cfg.user;
        Group = cfg.group;
        UMask = "0027";
        RuntimeDirectory = "kismet";
        RuntimeDirectoryMode = "0750";
        CapabilityBoundingSet = capabilities;
        AmbientCapabilities = capabilities;
        LockPersonality = true;
        NoNewPrivileges = true;
        PrivateDevices = false;
        PrivateTmp = true;
        PrivateUsers = false;
        ProtectClock = true;
        ProtectControlGroups = true;
        ProtectHome = true;
        ProtectHostname = true;
        ProtectKernelLogs = true;
        ProtectKernelModules = true;
        # Omit ProtectKernelTunables: capture_linux_wifi writes /sys/.../rfkill*/soft.
        # Omit MemoryDenyWriteExecute: device_rules.jit uses sljit RW->RX mprotect.
        ProtectProc = "invisible";
        ProtectSystem = "strict";
        RestrictNamespaces = true;
        RestrictSUIDSGID = true;
      }
      // lib.optionalAttrs defaultDataDir {
        StateDirectory = "kismet";
        StateDirectoryMode = "0750";
      }
      // lib.optionalAttrs (!defaultDataDir) {
        ReadWritePaths = [ cfg.dataDir ];
      };

      unitConfig.StartLimitIntervalSec = 5;
    };

    users.groups = lib.mkIf (cfg.group == "kismet") {
      kismet = { };
    };

    users.users = lib.mkIf (cfg.user == "kismet") {
      kismet = {
        inherit (cfg) group;
        description = "User for running Kismet";
        isSystemUser = true;
        home = cfg.dataDir;
      };
    };
  };
}
