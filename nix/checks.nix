{
  lib,
  pkgs,
  module,
  kismetPackage,
  kismetCapturePackage,
}:

let
  dummyKismet = pkgs.runCommandLocal "dummy-kismet" { } "mkdir -p $out/bin $out/etc $out/share";

  evalModuleWithPkgs =
    customPkgs: extra:
    lib.evalModules {
      specialArgs = {
        pkgs = customPkgs;
      };
      modules = [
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
          services.kismet.enable = true;
        }
        extra
      ];
    };

  evalModule =
    extra:
    evalModuleWithPkgs pkgs {
      imports = [
        { services.kismet.package = lib.mkDefault dummyKismet; }
        extra
      ];
    };

  allAssertionsPass = eval: lib.all (a: a.assertion) eval.config.assertions;

  baseEval = evalModule {
    services.kismet = {
      openFirewall = true;
      overrideFiles = [ "/run/secrets/kismet.conf" ];
      overrideDir = "/etc/kismet/site.d";
      extraConfig = "httpd.bind_address=0.0.0.0";
      settings = {
        kismet = {
          server.name = "test-scanner";
          source.iwl7260 = {
            _ = "wlp2s0";
            type = "linuxwifi";
            band24ghz = true;
            ht_channels = false;
          };
        };
        dot11.hide_data = true;
        btle.distance_exponent = 2.5;
        logging = {
          "types+" = "pcapng_ring";
          kismetdb.packet_filter = [
            "BTLE,any,AA:BB:CC:DD:EE:FF,block"
            "BTLE,any,11:22:33:44:55:66,block"
          ];
        };
        omitted_opt = null;
      };
    };
  };

  sslEval = evalModule {
    services.kismet = {
      openFirewall = true;
      settings.httpd.ssl.enabled = true;
    };
  };

  customPathsEval = evalModule {
    services.kismet = {
      dataDir = "/srv/kismet/";
      settings = {
        httpd.ssl.dir = "/srv/kismet-tls";
        logging = {
          prefix = "/var/log/kismet";
          pcapng_ring = {
            dir = "/run/kismet/ring";
            persist.dir = "/srv/captures";
          };
        };
      };
    };
  };

  expandedHomePrefixEval = evalModule {
    services.kismet.settings.logging.prefix = "%h/logs";
  };

  homeOverrideEval = evalModule {
    services.kismet.overrideFiles = [ "/home/alice/kismet-secret.conf" ];
  };

  overlaidDummy = dummyKismet // {
    passthru.fromKismetFlake = true;
  };
  overlayEval = evalModuleWithPkgs (pkgs // { kismet = overlaidDummy; }) { };

  badSamePortEval = evalModule {
    services.kismet.settings.httpd = {
      port = 2501;
      ssl = {
        enabled = true;
        port = 2501;
      };
    };
  };

  badEmptyValEval = evalModule {
    services.kismet.settings.foo = "";
  };

  badWhitespaceValEval = evalModule {
    services.kismet.settings.foo = "   ";
  };

  badNewlineEval = evalModule {
    services.kismet.settings.foo = "bar\nbaz=1";
  };

  badTopUnderscoreEval = evalModule {
    services.kismet.settings._ = "bad";
  };

  badDoublePlusEval = evalModule {
    services.kismet.settings."foo++" = "bar";
  };

  badDottedKeyEval = evalModule {
    services.kismet.settings."logging.prefix" = "/var/log/kismet";
  };

  badOverrideNewlineEval = evalModule {
    services.kismet.overrideFiles = [ "/run/secrets/a.conf\nhttpd.port=1" ];
  };

  moduleEvalCheck =
    assert allAssertionsPass baseEval;
    assert allAssertionsPass sslEval;
    assert allAssertionsPass customPathsEval;
    assert allAssertionsPass expandedHomePrefixEval;
    assert allAssertionsPass homeOverrideEval;
    assert allAssertionsPass overlayEval;
    assert !allAssertionsPass badSamePortEval;
    assert !allAssertionsPass badEmptyValEval;
    assert !allAssertionsPass badWhitespaceValEval;
    assert !allAssertionsPass badNewlineEval;
    assert !allAssertionsPass badTopUnderscoreEval;
    assert !allAssertionsPass badDoublePlusEval;
    assert !allAssertionsPass badDottedKeyEval;
    assert !allAssertionsPass badOverrideNewlineEval;
    assert baseEval.config.networking.firewall.allowedTCPPorts == [ 2501 ];
    assert baseEval.config.systemd.services.kismet.serviceConfig.ProtectHome == true;
    assert baseEval.config.systemd.services.kismet.serviceConfig.ProtectKernelTunables == true;
    assert
      sslEval.config.networking.firewall.allowedTCPPorts == [
        2501
        2502
      ];
    assert
      customPathsEval.config.systemd.services.kismet.serviceConfig.ReadWritePaths == [
        "/srv/kismet"
        "/var/log/kismet"
        "/srv/captures"
        "/srv/kismet-tls"
      ];
    assert !(customPathsEval.config.systemd.services.kismet.serviceConfig ? StateDirectory);
    # External dirs must NOT be chowned via tmpfiles `d`; only non-default dataDir is created.
    assert
      builtins.attrNames customPathsEval.config.systemd.tmpfiles.settings."10-kismet" == [
        "/srv/kismet"
      ];
    assert
      builtins.attrNames expandedHomePrefixEval.config.systemd.tmpfiles.settings."10-kismet" == [
        "/var/lib/kismet/logs"
      ];
    assert homeOverrideEval.config.systemd.services.kismet.serviceConfig.ProtectHome == false;
    assert overlayEval.config.services.kismet.package == overlaidDummy;
    pkgs.runCommandLocal "kismet-module-eval"
      {
        baseExecStart = baseEval.config.systemd.services.kismet.serviceConfig.ExecStart;
      }
      ''
        etc_dir="$(printf '%s\n' "$baseExecStart" | sed -n "s/.*--confdir '\?\([^ ']*\)'\?.*/\1/p")"
        site="$etc_dir/kismet_site.conf"
        test -f "$site"
        test "$(tail -c 1 "$site" | wc -l)" -eq 1

        grep -Fx 'httpd.bind_address=127.0.0.1' "$site"
        grep -Fx 'httpd.port=2501' "$site"
        grep -Fx 'kismet.server.name=test-scanner' "$site"
        grep -Fx 'kismet.source.iwl7260=wlp2s0' "$site"
        grep -Fx 'kismet.source.iwl7260.type=linuxwifi' "$site"
        grep -Fx 'kismet.source.iwl7260.band24ghz=true' "$site"
        grep -Fx 'kismet.source.iwl7260.ht_channels=false' "$site"
        grep -Fx 'dot11.hide_data=true' "$site"
        grep -Fx 'btle.distance_exponent=2.5' "$site"
        grep -Fx 'logging.types+=pcapng_ring' "$site"
        grep -Fx 'logging.kismetdb.packet_filter=BTLE,any,AA:BB:CC:DD:EE:FF,block' "$site"
        grep -Fx 'logging.kismetdb.packet_filter=BTLE,any,11:22:33:44:55:66,block' "$site"
        ! grep -q 'omitted_opt' "$site"
        ! grep -q 'httpd.ssl' "$site"

        extra_line="$(grep '^config\.opt_override=/nix/store/.*kismet_extra\.conf$' "$site")"
        extra_path="''${extra_line#config.opt_override=}"
        test "$(tail -c 1 "$extra_path" | wc -l)" -eq 1
        grep -Fx 'httpd.bind_address=0.0.0.0' "$extra_path"

        awk '
          /^config\.opt_override=.*kismet_extra\.conf$/ { e = NR }
          /^config\.opt_override=\/run\/secrets\/kismet\.conf$/ { f = NR }
          /^config\.opt_override_dir=\/etc\/kismet\/site\.d$/ { d = NR }
          END { exit !(e > 0 && f > e && d > f) }
        ' "$site"

        touch $out
      '';

  kismetCaptureCheck = pkgs.runCommandLocal "kismet-capture-check" { } ''
    for bin in \
      kismet_cap_linux_wifi \
      kismet_cap_ubertooth_one \
      kismet_cap_bladerf_wiphy \
      kismet_cap_hak5_wifi_coconut \
      kismet_cap_usbwifi \
      kismet_cap_usbwifi_modeswitch \
      kismet_cap_mm8108_halow \
      kismet_cap_sdr_rtl433 \
      kismet_cap_sdr_zigbee900; do
      test -x "${kismetCapturePackage}/bin/$bin"
    done
    test -x "${kismetCapturePackage}/share/kismet/zigbee900/zigbee900_live_rx.py"
    test ! -e "${kismetCapturePackage}/share/kismet/firmware"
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
          logging = {
            prefix = "/var/lib/kismet/logs";
            kismetdb.commit_interval = 30;
          };
        };
        extraConfig = "kismet.server.description=from-extra-config";
      };

      environment.systemPackages = [ pkgs.jq ];
    };

    testScript = ''
      machine.wait_for_unit("kismet.service")
      machine.wait_for_open_port(2501)

      logs = machine.succeed("journalctl -u kismet.service --no-pager")
      assert "Old config option names" not in logs, f"legacy option warning found:\n{logs}"
      assert "GLOBALHTTPDUSER" not in logs, f"GLOBALHTTPDUSER alert found:\n{logs}"
      assert "CONFIGERROR" not in logs, f"CONFIGERROR found:\n{logs}"
      assert "Illegal config option" not in logs, f"Illegal config option found:\n{logs}"
      assert "device rule(s), evaluated by the JIT" in logs, f"device rules/JIT did not load:\n{logs}"
      machine.succeed("test -d /var/lib/kismet/logs")
      machine.succeed("test ! -e ${kismetPackage}/share/kismet/firmware")
      machine.succeed("test -x ${kismetPackage}/share/kismet/zigbee900/zigbee900_live_rx.py")

      machine.succeed(
          "install -o kismet -g kismet -m 0600 /dev/null /var/lib/kismet/.kismet/kismet_httpd.conf",
          "printf 'httpd.username=admin\nhttpd.password=secret\n' > /var/lib/kismet/.kismet/kismet_httpd.conf",
      )
      machine.systemctl("restart kismet.service")
      machine.wait_for_unit("kismet.service")
      machine.wait_for_open_port(2501)

      logs2 = machine.succeed("journalctl -u kismet.service --no-pager")
      assert "GLOBALHTTPDUSER" not in logs2, f"GLOBALHTTPDUSER alert after auth:\n{logs2}"

      machine.succeed(
          "curl -fsS http://admin:secret@127.0.0.1:2501/system/status.json "
          "| jq -e '.\"kismet.system.server_name\" == \"vm-kismet\" "
          "and .\"kismet.system.server_description\" == \"from-override-dir\"'"
      )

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
  kismet-capture = kismetCaptureCheck;
}
