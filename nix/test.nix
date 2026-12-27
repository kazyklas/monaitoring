# NixOS VM test: the module starts monaitoring, the OnFailure hook reports a failed unit,
# monaitoring's own units do not report themselves, /metrics serves Prometheus text, and a
# linked NixOS configuration repository (nixosRepo) is checked out. RAID1, RAID5, Btrfs and ZFS
# out of loop devices lose drives, ext4 and XFS report an error, a program and the service of a
# normal user fail, and at the end the machine itself: made-up files in the unit tests cannot show
# that Linux really writes what monaitoring reads.
self: {
  name = "monaitoring";
  nodes.machine =
    { pkgs, ... }:
    let
      # A tiny configuration repository in the store, fetched over file:// (no network).
      configRepo =
        pkgs.runCommand "nixos-config-repo"
          {
            nativeBuildInputs = [ pkgs.git ];
            GIT_AUTHOR_NAME = "t";
            GIT_AUTHOR_EMAIL = "t@t";
            GIT_COMMITTER_NAME = "t";
            GIT_COMMITTER_EMAIL = "t@t";
          }
          ''
            mkdir -p $out/hosts/machine
            cd $out
            echo '{ ... }: { services.nginx.enable = true; }' > hosts/machine/default.nix
            git init --quiet --initial-branch=main
            git add .
            git commit --quiet -m init
          '';
    in
    {
      imports = [ self.nixosModules.default ];
      services.monaitoring = {
        enable = true;
        settings.detectors.dns.names = [ ];
        # A tier-2 chain whose fallback reads its key from the environment file; the
        # service must accept the config and start with the file loaded.
        settings.models.escalation = {
          provider = "claude-code";
          fallbacks = [
            {
              provider = "openai";
              url = "https://api.openai.com/v1";
              model = "gpt-5";
              api_key_env = "OPENAI_API_KEY";
            }
          ];
        };
        environmentFile = "/etc/monaitoring-env";
        # No Claude Code CLI: pkgs.claude-code is unfree, and the module refuses a claude-code
        # provider without it. The test calls no model.
        claudePackage = null;
        nixosRepo = {
          enable = true;
          url = "file://${configRepo}";
          path = "hosts/machine";
          forge = "gitea"; # read-only here; checks that the option reaches the config
        };
        settings.metrics.enabled = true;
        settings.detectors.storage.interval_s = 5;
        settings.detectors.crashes.interval_s = 5;
      };
      boot.swraid.enable = true;
      boot.swraid.mdadmConf = "PROGRAM ${pkgs.coreutils}/bin/true"; # silences its warning
      boot.supportedFilesystems = [
        "btrfs"
        "xfs"
        "zfs"
      ];
      boot.zfs.forceImportRoot = false;
      networking.hostId = "00000001"; # ZFS asks for one
      environment.etc."monaitoring-env".text = "OPENAI_API_KEY=sk-test";
      environment.systemPackages = [ pkgs.curl pkgs.jq pkgs.mdadm pkgs.btrfs-progs ];
      # Its main process crashes, as systemd sees it.
      systemd.services.segfault.serviceConfig = {
        Type = "simple";
        ExecStart = "${pkgs.bash}/bin/bash -c 'kill -SEGV $$$$'";
      };
      # A mount that fails: the file that it is to mount does not exist. (With a missing
      # device in /dev systemd would not even try, and the unit would stay inactive.)
      systemd.mounts = [
        {
          what = "/no-such-image";
          where = "/brokendrive";
          type = "ext4";
          options = "loop";
        }
      ];
      # Services of a normal user, which the systemd of the machine does not know.
      users.users.alice = {
        isNormalUser = true;
        uid = 1000;
        linger = true;
      };
      systemd.user.services.shop.serviceConfig.ExecStart =
        "${pkgs.bash}/bin/bash -c 'echo the shop has no database; exit 3'";
      systemd.services.broken = {
        serviceConfig = {
          Type = "oneshot";
          ExecStart = "${pkgs.coreutils}/bin/false";
        };
      };
    };

  testScript = ''
    machine.wait_for_unit("monaitoring.service")
    machine.wait_for_open_port(9130)
    machine.wait_for_file("/var/lib/monaitoring/hook-token")
    assert "/etc/monaitoring-env" in machine.succeed(
        "systemctl show -p EnvironmentFiles monaitoring.service"
    )

    # The drop-in applies to ordinary services, and is masked for monaitoring's own.
    assert "monaitoring-report@broken.service.service" in machine.succeed(
        "systemctl show -p OnFailure broken.service"
    )
    assert machine.succeed("systemctl show -p OnFailure monaitoring.service").strip() == "OnFailure="

    # Told after a minute (see the end), and not the command of `systemd-run`.
    machine.wait_for_unit("default.target", "alice")
    machine.systemctl("start shop.service", "alice")
    machine.succeed(
        "su -l alice -c 'XDG_RUNTIME_DIR=/run/user/1000 systemd-run --user --collect --unit=once false'"
    )

    machine.fail("systemctl start broken.service")
    machine.wait_until_succeeds(
        "curl -sf http://127.0.0.1:9130/api/incidents | jq -e '.[] | select(.title | test(\"broken.service\"))'",
        timeout=60,
    )
    # The report unit succeeded (it is collected, so look at the journal). It can still be
    # running here: the scan of the units may have opened the incident first.
    machine.wait_until_succeeds(
        "journalctl -u 'monaitoring-report@broken.service.service' | grep -c 'Finished\\|Deactivated'",
        timeout=60,
    )
    machine.succeed("curl -sf http://127.0.0.1:9130/api/health | jq -e '.status == \"ok\"'")
    machine.succeed("(monaitoring doctor || true) | grep -c '^ok    service: runs, and starts'")
    # `grep -c` and not `-q`, which stops reading at the first match: curl then fails.
    machine.succeed("curl -sf http://127.0.0.1:9130/ | grep -c '<div id=\"root\">'")

    # The configuration repository is checked out and its tools are offered.
    machine.wait_until_succeeds(
        "curl -sf http://127.0.0.1:9130/api/settings | jq -e '.nixos.commit != null and .nixos.branch == \"main\" and .nixos.forge == \"gitea\"'",
        timeout=60,
    )
    machine.succeed("curl -sf http://127.0.0.1:9130/api/settings | jq -e '.tools | index(\"nixos_read_file\")'")
    machine.succeed("test -f /var/lib/monaitoring/nixos-repo/hosts/machine/default.nix")
    # Prometheus exposition (metrics.enabled), with the failed unit counted.
    machine.succeed("curl -sf http://127.0.0.1:9130/metrics | grep -c '^monaitoring_build_info{'")
    machine.succeed(
        "curl -sf http://127.0.0.1:9130/metrics"
        " | grep -E '^monaitoring_signals_total\\{source=\"systemd\",status=\"failing\"\\} [1-9]'"
    )

    def watched(words):
        machine.wait_until_succeeds(
            "curl -sf http://127.0.0.1:9130/api/coverage"
            f" | jq -e '.areas[] | select(.id == \"storage\") | .detail | test(\"{words}\")'",
            timeout=90,
        )

    def incident(subject, states, words=""):
        try:
            machine.wait_until_succeeds(
                "curl -sf http://127.0.0.1:9130/api/incidents | jq -e '.[] | select("
                f"(.title | startswith(\"{subject}:\") and contains(\"{words}\"))"
                f" and (.state | test(\"{states}\")))'",
                timeout=90,
            )
        finally:
            print(
                machine.succeed(
                    "curl -sf http://127.0.0.1:9130/api/incidents | jq -c '.[] | [.state, .title]'"
                )
            )

    active, over = "open|diagnosed", "recovered|resolved"
    machine.fail("systemctl start brokendrive.mount")
    incident("brokendrive.mount", active, "the drive could not be mounted on /brokendrive")
    machine.succeed("systemctl reset-failed brokendrive.mount")
    incident("brokendrive.mount", over)
    machine.succeed(
        "for i in $(seq 0 10); do truncate -s 320M /var/tmp/$i.img;"
        " losetup /dev/loop$i /var/tmp/$i.img; done",
        "mdadm --create /dev/md0 --run --assume-clean --level=1 --raid-devices=2 /dev/loop[01]",
        "mdadm --create /dev/md1 --run --assume-clean --level=5 --raid-devices=3 /dev/loop[456]",
        "mkfs.ext4 -q /dev/md1",
        "mkfs.ext4 -q /dev/loop7",
        "mkfs.xfs -q /dev/loop10",
        "mkfs.btrfs -q -d raid1 -m raid1 /dev/loop2 /dev/loop3 && btrfs device scan",
        "zpool create tank mirror loop8 loop9",
        "mkdir /mnt-data /mnt-five /mnt-ext /mnt-xfs",
        "mount /dev/loop2 /mnt-data && mount /dev/md1 /mnt-five",
        "mount /dev/loop7 /mnt-ext && mount /dev/loop10 /mnt-xfs",
    )
    counted = machine.succeed("ls /sys/fs/ext4/*/errors_count | wc -l").strip()
    watched(
        "2 RAID arrays, 1 ZFS pool, 1 Btrfs file system,"
        f" errors of {int(counted) + 1} file systems"
    )

    # A mirror: a drive fails, and is put back.
    machine.succeed("mdadm /dev/md0 --fail /dev/loop1")
    machine.wait_until_succeeds("mdadm /dev/md0 --remove /dev/loop1", timeout=30)
    incident("RAID md0", active, "runs with 1 of 2 drives")
    machine.succeed("mdadm /dev/md0 --add /dev/loop1")
    incident("RAID md0", over)

    # The name of the drive comes from the ZFS event daemon.
    machine.succeed("zpool offline tank loop9")
    incident(
        "ZFS pool tank", active, "works, but a drive is missing or has errors: drive loop9 is offline"
    )
    machine.succeed("zpool online tank loop9")
    incident("ZFS pool tank", over)

    # Btrfs sees a missing drive when it is mounted without it.
    machine.succeed(
        "umount /mnt-data && losetup -d /dev/loop3 && btrfs device scan --forget",
        "mount -o degraded /dev/loop2 /mnt-data",
    )
    incident("Btrfs /mnt-data", active, "runs with 1 of 2 drives")
    machine.succeed(
        "umount /mnt-data && losetup /dev/loop3 /var/tmp/3.img && btrfs device scan",
        "mount /dev/loop2 /mnt-data",
    )
    incident("Btrfs /mnt-data", over)

    # Errors of file systems: a counter of ext4, a line of the kernel for XFS. In the same
    # moment they are one incident, with the title of the first.
    machine.succeed("echo test > /sys/fs/ext4/loop7/trigger_fs_error")
    incident("file system of /mnt-ext", active, "has 1 new error")
    machine.succeed("xfs_io -x -c shutdown /mnt-xfs")
    machine.wait_until_succeeds(
        "for i in $(curl -sf http://127.0.0.1:9130/api/incidents | jq '.[].id'); do"
        " curl -sf http://127.0.0.1:9130/api/incidents/$i; done | jq -e '.signals[]"
        " | select(.subject == \"file system of /mnt-xfs\")"
        " | select(.message | contains(\"XFS reports damage\"))'",
        timeout=90,
    )

    # RAID5: one drive, then one too many. mdadm refuses that, so the kernel is asked; it
    # fails the drive and answers "busy". This comes last: it cannot be repaired, and whatever
    # loses a drive in the same moment joins its incident.
    machine.succeed("mdadm /dev/md1 --fail /dev/loop4")
    incident("RAID md1", active, "runs with 2 of 3 drives: /mnt-five has no protection now")
    machine.execute("echo faulty > /sys/block/md1/md/dev-loop5/state")
    incident("RAID md1", active, "does not work (only 1 drive of 3 left): /mnt-five")

    # A program that crashes.
    machine.succeed("systemctl start segfault.service")
    # One incident with what the systemd detector says: the crash is in its history.
    machine.wait_until_succeeds(
        "for i in $(curl -sf http://127.0.0.1:9130/api/incidents | jq '.[].id'); do"
        " curl -sf http://127.0.0.1:9130/api/incidents/$i; done"
        " | grep -c 'crashed (SIGSEGV)'",
        timeout=90,
    )

    # The service of a user is told. The command of `systemd-run` failed too, but is over.
    incident("shop.service (user 1000)", active, "unit entered failed state")
    machine.succeed(
        "curl -sf http://127.0.0.1:9130/api/incidents"
        " | jq -e 'all(.[]; .title | contains(\"once.service\") | not)'"
    )
    # And what it wrote can be read. By itself that waits for 15 minutes after a boot, the
    # button on the page collects at once.
    api = "http://127.0.0.1:9130/api/incidents"
    shop = machine.succeed(
        f"curl -sf {api} | jq '.[] | select(.title | startswith(\"shop.service\")) | .id'"
    ).strip()
    machine.succeed(
        "curl -sf -X POST -H \"Authorization: Bearer $(cat /var/lib/monaitoring/admin-token)\""
        f" {api}/{shop}/evidence"
    )
    machine.wait_until_succeeds(
        f"curl -sf {api}/{shop} | grep -c 'the shop has no database'", timeout=60
    )

    # The computer loses power. The log of this boot is on its drive, without an end.
    machine.succeed("journalctl --sync && sync")
    machine.crash()
    machine.start()
    machine.wait_for_unit("monaitoring.service")
    incident("computer", active, "restarted without a shutdown")
  '';
}
