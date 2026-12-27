{
  lib,
  pkgs,
  module,
  kismetPackage,
}:

let
  evalModule =
    extra:
    lib.evalModules {
      specialArgs = { inherit pkgs; };
      modules = [
        # Minimal stubs for NixOS options referenced by nix/module.nix so
        # pure eval tests run fast on any platform (including macOS).
        {
          options = {
            assertions = lib.mkOption {
              type = lib.types.listOf (lib.types.attrsOf lib.types.anything);
              default = [ ];
            };
            networking.firewall.allowedTCPPorts = lib.mkOption {
              type = lib.types.listOf lib.types.port;
              default = [ ];
            };
            systemd.services = lib.mkOption {
              type = lib.types.attrsOf lib.types.anything;
              default = { };
            };
            systemd.tmpfiles.settings = lib.mkOption {
              type = lib.types.attrsOf lib.types.anything;
              default = { };
            };
            users.groups = lib.mkOption {
              type = lib.types.attrsOf lib.types.anything;
              default = { };
            };
            users.users = lib.mkOption {
              type = lib.types.attrsOf lib.types.anything;
              default = { };
            };
          };
        }
        module
        {
          services.kismet = {
            enable = true;
            package = lib.mkDefault (
              pkgs.runCommand "dummy-kismet" { } "mkdir -p $out/bin $out/etc $out/share"
            );
          };
        }
        extra
      ];
    };

  failedAssertions =
    eval: map (a: a.message) (builtins.filter (a: !a.assertion) eval.config.assertions);

  # Evaluate several scenarios and check assertions + firewall + generated config files in a derivation.
  baseEval = evalModule {
    services.kismet = {
      openFirewall = true;
      overrideFiles = [ "/run/secrets/kismet.conf" ];
      overrideDir = "/etc/kismet/site.d";
      extraConfig = "httpd.bind_address=0.0.0.0";
      settings = {
        kismet = {
          server.name = "test-scanner";
          source = {
            iwl7260 = {
              _ = "wlp2s0";
              type = "linuxwifi";
              band24ghz = true;
              ht_channels = false;
            };
            nrf52840-ble = {
              _ = "nrf51822";
              type = "nrf51822";
              baudrate = 1000000;
            };
          };
        };
        dot11.hide_data = true;
        btle.distance_exponent = 2.5;
        logging = {
          "types+" = "pcapng_ring";
          kismetdb = {
            commit_interval = 60;
            packet_filter = [
              "BTLE,any,AA:BB:CC:DD:EE:FF,block"
              "BTLE,any,11:22:33:44:55:66,block"
            ];
          };
        };
        omitted_opt = null;
      };
    };
  };

  sslDefaultPortEval = evalModule {
    services.kismet = {
      openFirewall = true;
      settings.httpd.ssl.enabled = true;
    };
  };

  flatDottedEval = evalModule {
    services.kismet = {
      openFirewall = true;
      settings = {
        "httpd.bind_address" = "0.0.0.0";
        "httpd.port" = 8080;
        "httpd.ssl.enabled" = true;
        "httpd.ssl.port" = 8443;
      };
    };
  };

  nullPortEval = evalModule {
    services.kismet = {
      openFirewall = true;
      settings.httpd.port = null;
    };
  };

  customDataDirEval = evalModule {
    services.kismet = {
      dataDir = "/srv/kismet";
      user = "alice";
      group = "staff";
    };
  };

  # Negative cases that MUST fail assertions.
  emptyValEval = evalModule { services.kismet.settings.kismet.server.name = ""; };
  newlineValEval = evalModule { services.kismet.settings.kismet.server.name = "a\nb"; };
  leadingSpaceEval = evalModule { services.kismet.settings.kismet.server.name = " foo"; };
  dupFlatNestedEval = evalModule {
    services.kismet.settings = {
      httpd.port = 2501;
      "httpd.port" = 8080;
    };
  };
  dupCaseEval = evalModule {
    services.kismet.settings = {
      Httpd.port = 2501;
      httpd.port = 8080;
    };
  };
  dupPlusEval = evalModule {
    services.kismet.settings.logging = {
      types = "kismet";
      "types+" = "wiglecsv";
    };
  };
  nonLeafPlusEval = evalModule {
    services.kismet.settings.kismet."source+".wlan0._ = "wlan0";
  };
  topLevelUnderscoreEval = evalModule {
    services.kismet.settings._ = "bad";
  };
  badFirewallPortEval = evalModule {
    services.kismet = {
      openFirewall = true;
      settings.httpd.port = "2501";
    };
  };

  evalAssertions = [
    {
      name = "baseEval has no failed assertions";
      ok = failedAssertions baseEval == [ ];
      detail = builtins.toJSON (failedAssertions baseEval);
    }
    {
      name = "baseEval opens default port 2501";
      ok = baseEval.config.networking.firewall.allowedTCPPorts == [ 2501 ];
      detail = builtins.toJSON baseEval.config.networking.firewall.allowedTCPPorts;
    }
    {
      name = "sslDefaultPortEval opens 2501 and default SSL 2502";
      ok =
        failedAssertions sslDefaultPortEval == [ ]
        &&
          sslDefaultPortEval.config.networking.firewall.allowedTCPPorts == [
            2501
            2502
          ];
      detail = builtins.toJSON sslDefaultPortEval.config.networking.firewall.allowedTCPPorts;
    }
    {
      name = "flatDottedEval opens custom 8080 and 8443 without collision";
      ok =
        failedAssertions flatDottedEval == [ ]
        &&
          flatDottedEval.config.networking.firewall.allowedTCPPorts == [
            8080
            8443
          ];
      detail = builtins.toJSON {
        fails = failedAssertions flatDottedEval;
        ports = flatDottedEval.config.networking.firewall.allowedTCPPorts;
      };
    }
    {
      name = "nullPortEval falls back to 2501";
      ok =
        failedAssertions nullPortEval == [ ]
        && nullPortEval.config.networking.firewall.allowedTCPPorts == [ 2501 ];
      detail = builtins.toJSON nullPortEval.config.networking.firewall.allowedTCPPorts;
    }
    {
      name = "customDataDirEval uses ReadWritePaths + tmpfiles and skips user/group creation";
      ok =
        !(customDataDirEval.config.systemd.services.kismet.serviceConfig ? StateDirectory)
        &&
          customDataDirEval.config.systemd.services.kismet.serviceConfig.ReadWritePaths == [ "/srv/kismet" ]
        && customDataDirEval.config.systemd.tmpfiles.settings."10-kismet" ? "/srv/kismet"
        && customDataDirEval.config.users.users == { }
        && customDataDirEval.config.users.groups == { };
      detail = "custom dataDir / user / group gating";
    }
    {
      name = "empty value rejected";
      ok = failedAssertions emptyValEval != [ ];
      detail = "expected assertion failure";
    }
    {
      name = "newline value rejected";
      ok = failedAssertions newlineValEval != [ ];
      detail = "expected assertion failure";
    }
    {
      name = "leading whitespace rejected";
      ok = failedAssertions leadingSpaceEval != [ ];
      detail = "expected assertion failure";
    }
    {
      name = "flat vs nested duplicate key rejected";
      ok = failedAssertions dupFlatNestedEval != [ ];
      detail = "expected assertion failure";
    }
    {
      name = "case-insensitive duplicate key rejected";
      ok = failedAssertions dupCaseEval != [ ];
      detail = "expected assertion failure";
    }
    {
      name = "simultaneous k and k+ rejected";
      ok = failedAssertions dupPlusEval != [ ];
      detail = "expected assertion failure";
    }
    {
      name = "non-leaf + suffix rejected";
      ok = failedAssertions nonLeafPlusEval != [ ];
      detail = "expected assertion failure";
    }
    {
      name = "top-level _ rejected";
      ok = failedAssertions topLevelUnderscoreEval != [ ];
      detail = "expected assertion failure";
    }
    {
      name = "non-integer firewall port rejected";
      ok = failedAssertions badFirewallPortEval != [ ];
      detail = "expected assertion failure";
    }
  ];

  failedEvalAssertions = builtins.filter (t: !t.ok) evalAssertions;

  moduleEvalCheck =
    assert lib.assertMsg (failedEvalAssertions == [ ]) (
      "module-eval assertion failures:\n"
      + lib.concatMapStringsSep "\n" (t: "  - ${t.name}: ${t.detail}") failedEvalAssertions
    );
    pkgs.runCommand "kismet-module-eval"
      {
        baseExecStart = baseEval.config.systemd.services.kismet.serviceConfig.ExecStart;
        flatExecStart = flatDottedEval.config.systemd.services.kismet.serviceConfig.ExecStart;
      }
      ''
        extract_confdir() {
          printf '%s\n' "$1" | sed -n "s/.*--confdir '\?\([^ ']*\)'\?.*/\1/p"
        }

        base_etc="$(extract_confdir "$baseExecStart")"
        flat_etc="$(extract_confdir "$flatExecStart")"

        site="$base_etc/kismet_site.conf"
        test -f "$site"

        # Verify trailing newline on kismet_site.conf (configfile.cc feof quirk).
        test "$(tail -c 1 "$site" | wc -l)" -eq 1

        grep -Fx 'httpd.bind_address=127.0.0.1' "$site"
        grep -Fx 'httpd.port=2501' "$site"
        grep -Fx 'kismet.server.name=test-scanner' "$site"
        grep -Fx 'kismet.source.iwl7260=wlp2s0' "$site"
        grep -Fx 'kismet.source.iwl7260.type=linuxwifi' "$site"
        grep -Fx 'kismet.source.iwl7260.band24ghz=true' "$site"
        grep -Fx 'kismet.source.iwl7260.ht_channels=false' "$site"
        grep -Fx 'kismet.source.nrf52840-ble=nrf51822' "$site"
        grep -Fx 'kismet.source.nrf52840-ble.baudrate=1000000' "$site"
        grep -Fx 'dot11.hide_data=true' "$site"
        grep -Fx 'btle.distance_exponent=2.5' "$site"
        grep -Fx 'logging.types+=pcapng_ring' "$site"
        grep -Fx 'logging.kismetdb.commit_interval=60' "$site"
        grep -Fx 'logging.kismetdb.packet_filter=BTLE,any,AA:BB:CC:DD:EE:FF,block' "$site"
        grep -Fx 'logging.kismetdb.packet_filter=BTLE,any,11:22:33:44:55:66,block' "$site"
        ! grep -q 'omitted_opt' "$site"

        # Verify extraConfig is loaded via config.opt_override and ends with '\n'.
        extra_line="$(grep '^config\.opt_override=/nix/store/.*kismet_extra\.conf$' "$site")"
        extra_path="''${extra_line#config.opt_override=}"
        test -f "$extra_path"
        test "$(tail -c 1 "$extra_path" | wc -l)" -eq 1
        grep -Fx 'httpd.bind_address=0.0.0.0' "$extra_path"

        # Verify override ordering: extraConfig < overrideFiles < overrideDir.
        awk '
          /^config\.opt_override=.*kismet_extra\.conf$/ { e = NR }
          /^config\.opt_override=\/run\/secrets\/kismet\.conf$/ { f = NR }
          /^config\.opt_override_dir=\/etc\/kismet\/site\.d$/ { d = NR }
          END { exit !(e > 0 && f > e && d > f) }
        ' "$site"

        # Verify flat dotted keys suppress default injection.
        flat_site="$flat_etc/kismet_site.conf"
        grep -Fx 'httpd.bind_address=0.0.0.0' "$flat_site"
        grep -Fx 'httpd.port=8080' "$flat_site"
        ! grep -Fx 'httpd.bind_address=127.0.0.1' "$flat_site"
        ! grep -Fx 'httpd.port=2501' "$flat_site"

        touch $out
      '';

  nixosTest = pkgs.testers.runNixOSTest {
    name = "kismet-module";

    nodes.machine = {
      imports = [ module ];

      environment.etc."kismet/site.d/10-override.conf" = {
        text = ''
          kismet.server.description=from-override-dir
        '';
        mode = "0640";
        user = "root";
        group = "kismet";
      };

      services.kismet = {
        enable = true;
        package = kismetPackage;
        openFirewall = true;
        overrideDir = "/etc/kismet/site.d";
        settings = {
          kismet.server = {
            name = "vm-kismet";
            description = "from-settings";
          };
          dot11.hide_data = true;
          logging.kismetdb.commit_interval = 30;
        };
        # Single line with no trailing newline: must override settings and not be dropped.
        extraConfig = "kismet.server.description=from-extra-config";
      };

      environment.systemPackages = [ pkgs.jq ];
    };

    testScript = ''
      machine.wait_for_unit("kismet.service")
      machine.wait_for_open_port(2501)

      # Ensure zero legacy-option errors, GLOBALHTTPDUSER, or CONFIGERROR alerts.
      logs = machine.succeed("journalctl -u kismet.service --no-pager")
      assert "Old config option names" not in logs, f"legacy option warning found:\n{logs}"
      assert "GLOBALHTTPDUSER" not in logs, f"GLOBALHTTPDUSER alert found:\n{logs}"
      assert "CONFIGERROR" not in logs, f"CONFIGERROR found:\n{logs}"
      assert "Illegal config option" not in logs, f"Illegal config option found:\n{logs}"

      # Verify shipped *.txt device rules files loaded and compiled via JIT.
      assert "device rule(s), evaluated by the JIT" in logs, f"device rules/JIT did not load:\n{logs}"

      # Configure login in %h/.kismet/kismet_httpd.conf (must NOT trigger GLOBALHTTPDUSER).
      machine.succeed(
          "install -o kismet -g kismet -m 0600 /dev/null /var/lib/kismet/.kismet/kismet_httpd.conf",
          "printf 'httpd.username=admin\nhttpd.password=secret\n' > /var/lib/kismet/.kismet/kismet_httpd.conf",
      )
      machine.systemctl("restart kismet.service")
      machine.wait_for_unit("kismet.service")
      machine.wait_for_open_port(2501)

      logs2 = machine.succeed("journalctl -u kismet.service --no-pager")
      assert "GLOBALHTTPDUSER" not in logs2, f"GLOBALHTTPDUSER alert after auth:\n{logs2}"

      # Verify status endpoint + overrideDir winning over extraConfig winning over settings.
      machine.succeed(
          "curl -fsS http://admin:secret@127.0.0.1:2501/system/status.json "
          "| jq -e '.\"kismet.system.server_name\" == \"vm-kismet\" "
          "and .\"kismet.system.server_description\" == \"from-override-dir\"'"
      )

      # Remove overrideDir file and confirm single-line extraConfig overrides settings.
      machine.succeed("rm /etc/kismet/site.d/10-override.conf")
      machine.systemctl("restart kismet.service")
      machine.wait_for_unit("kismet.service")
      machine.wait_for_open_port(2501)

      machine.succeed(
          "curl -fsS http://admin:secret@127.0.0.1:2501/system/status.json "
          "| jq -e '.\"kismet.system.server_description\" == \"from-extra-config\"'"
      )
    '';
  };
in
{
  module-eval = moduleEvalCheck;
}
// lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
  nixos-test = nixosTest;
}
