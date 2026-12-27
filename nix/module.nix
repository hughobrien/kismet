{
  packageArgs ? { },
}:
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

  freeform =
    options:
    lib.mkOption {
      type = lib.types.submodule {
        freeformType = lib.types.attrsOf settingsValueType;
        inherit options;
      };
      default = { };
    };

  opt =
    type: default:
    lib.mkOption {
      inherit type default;
    };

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

  isNestedAttrs = v: lib.isAttrs v && !(v ? outPath) && !(v ? __toString);

  flattenAttrs =
    prefix: attrs:
    lib.concatMap (
      { name, value }:
      let
        hasDot = lib.hasInfix "." name;
        fullKey =
          if name == "_" then
            prefix
          else if prefix == "" then
            name
          else
            "${prefix}.${name}";
      in
      if isNestedAttrs value then
        map (e: e // { hasDot = e.hasDot || hasDot; }) (flattenAttrs fullKey value)
      else
        let
          isAppend = lib.hasSuffix "+" fullKey;
          key = if isAppend then lib.removeSuffix "+" fullKey else fullKey;
        in
        [
          {
            inherit key value hasDot;
            lowerKey = lib.toLower key;
            op = if isAppend then "+=" else "=";
          }
        ]
    ) (lib.attrsToList attrs);

  activeEntries = builtins.filter (e: e.value != null) (flattenAttrs "" cfg.settings);
  toVals = e: map formatScalar (if lib.isList e.value then e.value else [ e.value ]);
  hasChars = chars: s: builtins.any (c: lib.hasInfix c s) chars;

  hasInvalidScalar = builtins.any (s: lib.trim s == "" || hasChars [ "\n" "\r" ] s) (
    lib.concatMap toVals activeEntries
  );

  hasInvalidKey = builtins.any (
    e:
    e.hasDot
    || e.key == ""
    || lib.trim e.key != e.key
    || lib.hasSuffix "+" e.key
    || hasChars [
      "="
      "#"
      "\n"
      "\r"
    ] e.key
  ) activeEntries;

  hasInvalidOverride = builtins.any (s: lib.trim s == "" || hasChars [ "\n" "\r" ] s) (
    cfg.overrideFiles ++ lib.optional (cfg.overrideDir != null) cfg.overrideDir
  );

  assignKeys = map (e: e.lowerKey) (builtins.filter (e: e.op == "=") activeEntries);
  hasDuplicateKeys = builtins.length assignKeys != builtins.length (lib.unique assignKeys);

  settingLines = lib.concatMap (e: map (v: "${e.key}${e.op}${v}") (toVals e)) activeEntries;

  # Kismet's configfile.cc breaks on EOF when the final line has no trailing '\n'.
  extraConfFile = pkgs.writeText "kismet_extra.conf" (cfg.extraConfig + "\n");

  overrideLines =
    lib.optional (cfg.extraConfig != "") "config.opt_override=${extraConfFile}"
    ++ map (f: "config.opt_override=${f}") cfg.overrideFiles
    ++ lib.optional (cfg.overrideDir != null) "config.opt_override_dir=${cfg.overrideDir}";

  siteConf = pkgs.writeText "kismet_site.conf" (
    lib.concatStringsSep "\n" (settingLines ++ overrideLines) + "\n"
  );

  etcDir = pkgs.runCommandLocal "kismet-etc" { } ''
    shopt -s nullglob
    mkdir -p $out
    for f in ${cfg.package}/etc/*; do
      ln -s "$f" "$out/"
    done
    ln -sf ${siteConf} $out/kismet_site.conf
  '';

  httpPort = cfg.settings.httpd.port;
  sslEnabled = cfg.settings.httpd.ssl.enabled == true;
  sslPort = if cfg.settings.httpd.ssl.port == null then 2502 else cfg.settings.httpd.ssl.port;

  normPath =
    p:
    let
      s = toString p;
    in
    if s == "/" then "/" else lib.removeSuffix "/" s;
  isUnder = base: p: p == base || lib.hasPrefix "${base}/" p;

  normDataDir = normPath cfg.dataDir;
  defaultDataDir = normDataDir == "/var/lib/kismet";

  expandOptPath =
    p:
    if p == null then
      null
    else if p == "%h" then
      normDataDir
    else if lib.hasPrefix "%h/" p then
      normPath "${normDataDir}/${lib.removePrefix "%h/" p}"
    else if lib.hasPrefix "/" p then
      normPath p
    else
      null;

  logPrefix = expandOptPath cfg.settings.logging.prefix;

  extraWriteDirs = lib.unique (
    builtins.filter (p: p != null) [
      logPrefix
      (expandOptPath cfg.settings.logging.pcapng_ring.dir)
      (expandOptPath cfg.settings.logging.pcapng_ring.persist.dir)
      (expandOptPath cfg.settings.httpd.ssl.dir)
    ]
  );

  readWritePaths =
    lib.optional (!defaultDataDir) normDataDir
    ++ builtins.filter (p: !(isUnder normDataDir p) && !(isUnder "/run/kismet" p)) extraWriteDirs;

  # Only create/chown dataDir (if non-default) and logging.prefix when strictly inside dataDir;
  # never emit tmpfiles `d` on arbitrary external directories the operator owns.
  tmpfileDirs =
    lib.optional (!defaultDataDir) normDataDir
    ++ lib.optional (
      logPrefix != null && logPrefix != normDataDir && isUnder normDataDir logPrefix
    ) logPrefix;

  needsHome = builtins.any (p: isUnder "/home" p || isUnder "/root" p || isUnder "/run/user" p) (
    [ normDataDir ]
    ++ extraWriteDirs
    ++ cfg.overrideFiles
    ++ lib.optional (cfg.overrideDir != null) cfg.overrideDir
  );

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
      default =
        if pkgs.kismet.passthru.fromKismetFlake or false then
          pkgs.kismet
        else
          pkgs.callPackage ./package.nix packageArgs;
      defaultText = lib.literalExpression "if pkgs.kismet.passthru.fromKismetFlake or false then pkgs.kismet else pkgs.callPackage ./package.nix { ... }";
      description = ''
        The Kismet package to use. Uses `pkgs.kismet` when provided by this
        flake's overlay, otherwise builds from this flake against the system's
        `pkgs` (respecting dependency overlays).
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
      type = lib.types.pathWith {
        inStore = false;
        absolute = true;
      };
      default = "/var/lib/kismet";
      description = "Kismet home and working directory (`--homedir` / `%h`).";
    };

    openFirewall = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Open the firewall for `settings.httpd.port` (default 2501) and, when
        `settings.httpd.ssl.enabled` is true, `settings.httpd.ssl.port` (default 2502).
        Does not inspect ports overridden via `extraConfig`, `overrideFiles`, or `overrideDir`.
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

    settings =
      freeform {
        httpd = freeform {
          bind_address = opt lib.types.str "127.0.0.1";
          port = opt lib.types.port 2501;
          ssl = freeform {
            enabled = opt (lib.types.nullOr lib.types.bool) null;
            port = opt (lib.types.nullOr lib.types.port) null;
            dir = opt (lib.types.nullOr lib.types.str) null;
          };
        };
        logging = freeform {
          prefix = opt (lib.types.nullOr lib.types.str) null;
          pcapng_ring = freeform {
            dir = opt (lib.types.nullOr lib.types.str) null;
            persist = freeform {
              dir = opt (lib.types.nullOr lib.types.str) null;
            };
          };
        };
      }
      // {
        description = ''
          Kismet configuration rendered into `kismet_site.conf`.
          Nested attribute sets flatten with `.`; `_` emits the parent key for
          tree-group roots (`kismet.source.<label> = { _ = "wlan0"; ... }`);
          lists emit repeated `key=val` lines; a trailing `+` emits `+=`;
          `null` omits the key. `httpd.bind_address` defaults to `127.0.0.1`
          and `httpd.port` defaults to `2501`.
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
        assertion = !(sslEnabled && httpPort == sslPort);
        message = "services.kismet.settings.httpd.port and httpd.ssl.port must differ when httpd.ssl.enabled is true";
      }
      {
        assertion = !hasInvalidKey;
        message = "services.kismet.settings keys must use nested attributes (no '.' inside names), be non-empty, trimmed, and free of '=', '#', trailing '++', and line breaks";
      }
      {
        assertion = !hasInvalidScalar;
        message = "services.kismet.settings values must be non-empty (not whitespace-only) and free of line breaks";
      }
      {
        assertion = !hasInvalidOverride;
        message = "services.kismet.overrideFiles and overrideDir must be non-empty and free of line breaks";
      }
      {
        assertion = !hasDuplicateKeys;
        message = "services.kismet.settings contains duplicate flattened keys";
      }
    ];

    networking.firewall.allowedTCPPorts =
      lib.optional cfg.openFirewall httpPort ++ lib.optional (cfg.openFirewall && sslEnabled) sslPort;

    systemd.tmpfiles.settings = lib.mkIf (tmpfileDirs != [ ]) {
      "10-kismet" = lib.genAttrs tmpfileDirs (_dir: {
        d = {
          inherit (cfg) user group;
          mode = "0750";
        };
      });
    };

    systemd.services.kismet = {
      description = "Kismet wireless monitoring service";
      after = [ "network.target" ];
      wantedBy = [ "multi-user.target" ];

      serviceConfig = {
        Type = "simple";
        ExecStart = lib.escapeShellArgs [
          "${cfg.package}/bin/kismet"
          "--homedir"
          normDataDir
          "--confdir"
          "${etcDir}"
          "--datadir"
          "${cfg.package}/share"
          "--no-ncurses"
        ];
        WorkingDirectory = normDataDir;
        Restart = "always";
        RestartSec = 1;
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
        PrivateTmp = true;
        ProtectClock = true;
        ProtectControlGroups = true;
        ProtectHome = !needsHome;
        ProtectHostname = true;
        ProtectKernelLogs = true;
        ProtectKernelModules = true;
        ProtectKernelTunables = true;
        # Omit MemoryDenyWriteExecute: device_rules.jit uses sljit RW->RX mprotect.
        ProtectProc = "invisible";
        ProtectSystem = "strict";
        RestrictAddressFamilies = [
          "AF_INET"
          "AF_INET6"
          "AF_UNIX"
          "AF_NETLINK"
          "AF_PACKET"
          "AF_BLUETOOTH"
        ];
        RestrictNamespaces = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        SystemCallArchitectures = "native";
      }
      // lib.optionalAttrs defaultDataDir {
        StateDirectory = "kismet";
        StateDirectoryMode = "0750";
      }
      // lib.optionalAttrs (readWritePaths != [ ]) {
        ReadWritePaths = readWritePaths;
      };
    };

    users.groups = lib.mkIf (cfg.group == "kismet") {
      kismet = { };
    };

    users.users = lib.mkIf (cfg.user == "kismet") {
      kismet = {
        inherit (cfg) group;
        description = "User for running Kismet";
        isSystemUser = true;
        home = normDataDir;
      };
    };
  };
}
