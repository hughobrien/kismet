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

  hasEdgeWhitespace =
    s: lib.hasPrefix " " s || lib.hasSuffix " " s || lib.hasPrefix "\t" s || lib.hasSuffix "\t" s;

  hasLineBreak = s: lib.hasInfix "\n" s || lib.hasInfix "\r" s;

  # Mirrors Kismet's config_file::line_safe() in configfile.cc.
  validateLine =
    key: op: val:
    lib.optional (key == "") "services.kismet.settings: empty config key"
    ++ lib.optional (val == "") "services.kismet.settings: empty value for '${key}' (use null to omit)"
    ++ lib.optional (lib.hasInfix "=" key) "services.kismet.settings: key '${key}' cannot contain '='"
    ++ lib.optional (lib.hasPrefix "#" key) "services.kismet.settings: key '${key}' cannot start with '#'"
    ++ lib.optional (lib.hasSuffix "+" key) "services.kismet.settings: key '${key}' cannot end with '+'"
    ++ lib.optional (hasEdgeWhitespace key) "services.kismet.settings: key '${key}' cannot have leading or trailing whitespace"
    ++ lib.optional (hasEdgeWhitespace val) "services.kismet.settings: value for '${key}' cannot have leading or trailing whitespace"
    ++ lib.optional (hasLineBreak key) "services.kismet.settings: key '${key}' cannot contain line breaks"
    ++ lib.optional (hasLineBreak val) "services.kismet.settings: value for '${key}' cannot contain line breaks"
    ++ lib.optional (
      builtins.stringLength key + builtins.stringLength op + builtins.stringLength val + 1 >= 8192
    ) "services.kismet.settings: line for '${key}' exceeds Kismet's 8191-byte limit";

  validatePathDirective =
    optName: val:
    lib.optional (val == "") "services.kismet.${optName}: path cannot be empty"
    ++ lib.optional (hasEdgeWhitespace val) "services.kismet.${optName}: path '${val}' cannot have leading or trailing whitespace"
    ++ lib.optional (hasLineBreak val) "services.kismet.${optName}: path '${val}' cannot contain line breaks"
    ++ lib.optional (
      builtins.stringLength val >= 8160
    ) "services.kismet.${optName}: path '${val}' exceeds Kismet's line length limit";

  isNestedAttrs = v: lib.isAttrs v && !(lib.isDerivation v) && !(v ? outPath);

  flattenAttrs =
    prefix: attrs:
    lib.concatMap (
      { name, value }:
      let
        isRoot = name == "_";
        fullKey =
          if isRoot then
            prefix
          else if prefix == "" then
            name
          else
            "${prefix}.${name}";
      in
      if name == "" then
        [
          {
            error = "services.kismet.settings: empty attribute name${
              lib.optionalString (prefix != "") " under '${prefix}'"
            }";
          }
        ]
      else if isRoot && prefix == "" then
        [
          {
            error = "services.kismet.settings: '_' is only valid inside a nested attribute set";
          }
        ]
      else if isNestedAttrs value then
        if isRoot then
          [
            {
              error = "services.kismet.settings: '_' under '${prefix}' must be a scalar or list, not an attribute set";
            }
          ]
        else if lib.hasSuffix "+" name then
          [
            {
              error = "services.kismet.settings: '+' append suffix on '${fullKey}' is only valid on leaf keys";
            }
          ]
        else
          flattenAttrs fullKey value
      else
        let
          isAppend = lib.hasSuffix "+" fullKey;
          key = if isAppend then lib.removeSuffix "+" fullKey else fullKey;
          op = if isAppend then "+=" else "=";
          lowerKey = lib.toLower key;
        in
        [
          {
            inherit
              fullKey
              key
              lowerKey
              op
              value
              ;
          }
        ]
    ) (lib.attrsToList attrs);

  rawEntries = flattenAttrs "" cfg.settings;
  structuralErrors = map (e: e.error) (builtins.filter (e: e ? error) rawEntries);
  leafEntries = builtins.filter (e: !(e ? error)) rawEntries;

  groupedByLower = builtins.groupBy (e: e.lowerKey) leafEntries;
  duplicateErrors = lib.concatMap (
    { name, value }:
    lib.optional (builtins.length value > 1) (
      "services.kismet.settings: duplicate key '${name}' (from ${
        lib.concatMapStringsSep ", " (e: "'${e.fullKey}'") value
      })"
    )
  ) (lib.attrsToList groupedByLower);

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

  lineValidationErrors = lib.concatMap (
    e:
    if e.value == null then
      [ ]
    else
      let
        vals = map formatScalar (if lib.isList e.value then e.value else [ e.value ]);
      in
      lib.concatMap (v: validateLine e.key e.op v) vals
  ) leafEntries;

  overrideValidationErrors =
    lib.concatMap (validatePathDirective "overrideFiles") cfg.overrideFiles
    ++ lib.optionals (cfg.overrideDir != null) (validatePathDirective "overrideDir" cfg.overrideDir);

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

  siteConfText = lib.concatStringsSep "\n" (defaultLines ++ settingLines ++ overrideLines) + "\n";

  siteConf = pkgs.writeText "kismet_site.conf" siteConfText;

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

  allValidationErrors =
    structuralErrors ++ duplicateErrors ++ lineValidationErrors ++ overrideValidationErrors;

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
      description = ''
        Kismet home and working directory (`--homedir` / `%h`).
        Runtime state (such as `%h/.kismet/kismet_httpd.conf` and `session.db`)
        and default logs (`logging.prefix=./`) are written here.
      '';
    };

    openFirewall = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Open the firewall for `httpd.port` (default 2501) and, when
        `httpd.ssl.enabled` is true, `httpd.ssl.port` (default 2502).
        Only inspects ports configured in `settings`, not `extraConfig`
        or out-of-tree overrides.
      '';
    };

    overrideFiles = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "/run/secrets/kismet.conf" ];
      description = ''
        Optional out-of-tree config files loaded via `config.opt_override=`
        after `settings` and `extraConfig` (e.g. secret files or host-local
        position overrides owned by root and readable by the Kismet group).
      '';
    };

    overrideDir = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "/etc/kismet/site.d";
      description = ''
        Optional directory of `*.conf` override files loaded via
        `config.opt_override_dir=` in natural order after `settings`,
        `extraConfig`, and `overrideFiles`.
      '';
    };

    settings = lib.mkOption {
      type = lib.types.attrsOf settingsValueType;
      default = { };
      description = ''
        Kismet configuration rendered into `kismet_site.conf`.

        - Nested attribute sets flatten to dotted Kismet option names
          (e.g. `dot11.hide_data = true`).
        - Inside a nested attribute set, `_` emits the parent key itself,
          matching Kismet's tree-group syntax (e.g.
          `kismet.source.iwl7260 = { _ = "wlp2s0"; type = "linuxwifi"; }`).
          Note that emitting `kismet.source.<label>=<iface>` also sets
          `name=<label>` unless overridden.
        - Lists emit repeated `key=val` lines (for multi-value keys such as
          `logging.types` or `logging.kismetdb.packet_filter`). Comma-separated
          single values such as `channels` should be plain strings.
        - A leaf key ending in `+` emits `+=` (e.g. `logging."types+" = "pcapng_ring"`).
        - `null` omits the key.
        - Unless set here, `httpd.bind_address` defaults to `127.0.0.1` and
          `httpd.port` defaults to `2501`.
      '';
      example = lib.literalExpression ''
        {
          kismet = {
            server.name = "scanner";
            source.wlan0 = {
              _ = "wlan0";
              type = "linuxwifi";
              band24ghz = true;
            };
          };
          httpd.bind_address = "0.0.0.0";
          dot11.hide_data = true;
          logging.kismetdb.commit_interval = 60;
        }
      '';
    };

    extraConfig = lib.mkOption {
      type = lib.types.lines;
      default = "";
      description = ''
        Raw Kismet configuration loaded via `config.opt_override=` after
        `settings` (and before `overrideFiles` / `overrideDir`).
        Because Kismet loads this as an override file, plain `key=val` lines
        replace keys and tree groups defined in `settings`; use `key+=val`
        to append to multi-value options.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    assertions =
      map (msg: {
        assertion = false;
        message = msg;
      }) allValidationErrors
      ++ [
        {
          assertion = !cfg.openFirewall || isValidPort httpPort;
          message = "services.kismet.openFirewall requires settings.httpd.port to be an integer TCP port (1-65535)";
        }
        {
          assertion = !cfg.openFirewall || rawSslEnabled == null || lib.isBool rawSslEnabled;
          message = "services.kismet.openFirewall requires settings.httpd.ssl.enabled to be a boolean";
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
