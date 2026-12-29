use malo_core::ssh::{
    RiskLevel, classify_command_risk, suggest_ssh_alternatives, suggest_ssh_alternatives_with_mode,
};
use malo_core::{Environment, SshConfig, SshHost};

fn sample_ssh_config() -> SshConfig {
    let mut cfg = SshConfig::default();
    let mut dev = SshHost::simple(
        "dev".to_owned(),
        Environment::Dev,
        "dev.example.invalid".to_owned(),
    );
    dev.tags = vec!["web".to_owned(), "linux".to_owned()];
    cfg.hosts.push(dev);
    let mut prod = SshHost::simple(
        "prod".to_owned(),
        Environment::Prod,
        "prod.example.invalid".to_owned(),
    );
    prod.tags = vec!["db".to_owned()];
    cfg.hosts.push(prod);
    cfg
}

#[test]
fn classify_command_risk_covers_all_segment_categories() {
    let dangerous = [
        "rm -rf /tmp/foo",
        "rmdir /tmp/foo",
        "dd if=/dev/zero of=/tmp/x",
        "chmod 755 app.sh",
        "chown root app.sh",
        "kill 1234",
        "crontab -l",
        "cd /etc/nginx",
        "cd /home/user/.ssh",
        "cd /app/../root",
        "ps e",
        "ps auxe",
        "ps -p 1 eww",
        "jq env data.json",
        "yq .environment cfg.yaml",
        "docker run --rm alpine ls",
        "git push origin main",
        "git reset --hard HEAD",
        "apt install --force-yes pkg",
        "docker volume delete vol1",
        "FOO=bar ls",
        "",
        "echo 'unclosed",
    ];
    for cmd in dangerous {
        assert_eq!(
            classify_command_risk(cmd),
            RiskLevel::Dangereux,
            "expected Dangereux for: {cmd}"
        );
    }

    let write_cmds = [
        "cd /srv/app",
        "cd",
        "jq .items data.json",
        "yq .version chart.yaml",
        "sed -i s/a/b/ file.txt",
        "sed --in-place s/a/b/ file.txt",
        "mv a.txt b.txt",
        "cp a.txt b.txt",
        "mkdir -p logs",
        "git status",
        "docker ps",
        "systemctl status nginx",
        "unknown_custom_tool --flag",
    ];
    for cmd in write_cmds {
        assert_eq!(
            classify_command_risk(cmd),
            RiskLevel::Ecriture,
            "expected Ecriture for: {cmd}"
        );
    }

    let read_cmds = [
        "ps -e",
        "ps aux",
        "ps -ef",
        "sed -n 1,20p app.log",
        "ls -la /srv",
        "cat app.log",
        "head -n 10 app.log",
        "tail -n 10 app.log",
        "grep error app.log",
        "rg error src",
        "stat app.log",
        "wc -l app.log",
        "df -h",
        "du -sh /srv",
        "uptime",
        "uname -a",
        "whoami",
        "id",
        "pwd",
        "free -m",
        "echo hello",
    ];
    for cmd in read_cmds {
        assert_eq!(
            classify_command_risk(cmd),
            RiskLevel::Lecture,
            "expected Lecture for: {cmd}"
        );
    }
}

#[test]
fn readonly_tool_mutates_distinguishes_read_and_write_flags() {
    let readonly = [
        "journalctl -u nginx -n 50",
        "journalctl --since yesterday",
        "date",
        "date -u",
        "date +%s",
        "date -d 2026-01-01 +%Y",
        "hostname",
        "hostname -f",
        "hostname -I",
        "hostname --fqdn",
    ];
    for cmd in readonly {
        assert_eq!(
            classify_command_risk(cmd),
            RiskLevel::Lecture,
            "expected Lecture for: {cmd}"
        );
    }

    let mutating = [
        "journalctl --vacuum-time 7d",
        "journalctl --vac=10M",
        "journalctl --rotate",
        "journalctl --rot",
        "journalctl --flush",
        "journalctl --sync",
        "journalctl --relinquish-var",
        "journalctl --smart-relinquish-var",
        "journalctl --update-catalog",
        "journalctl --setup-keys",
        "date -s 12:00:00",
        "date -us 12:00:00",
        "date --set 2026-01-01",
        "date --set=2026-01-01",
        "date --se=2026-01-01",
        "hostname newbox",
        "hostname -F /srv/name",
        "hostname --file /srv/name",
        "hostname --fi=/srv/name",
    ];
    for cmd in mutating {
        assert_eq!(
            classify_command_risk(cmd),
            RiskLevel::Ecriture,
            "expected Ecriture for: {cmd}"
        );
    }
}

#[test]
fn suggest_ssh_alternatives_handles_unknown_host_and_tag_modes() {
    let empty_cfg = SshConfig::default();
    let empty_unknown =
        suggest_ssh_alternatives(&empty_cfg, "ghost", "hôte SSH inconnu : 'ghost'", &[]);
    assert!(
        empty_unknown
            .iter()
            .any(|s| s.contains("Aucun hôte SSH n'est déclaré"))
    );
    assert!(
        empty_unknown
            .iter()
            .any(|s| s.contains("malo ssh host add --alias ghost"))
    );
    assert_eq!(
        empty_unknown,
        suggest_ssh_alternatives_with_mode(
            &empty_cfg,
            "ghost",
            "hôte SSH inconnu : 'ghost'",
            &[],
            false
        )
    );

    let mut many_cfg = SshConfig::default();
    for i in 0..8 {
        many_cfg.hosts.push(SshHost::simple(
            format!("h{i}"),
            Environment::Dev,
            format!("h{i}.example.invalid"),
        ));
    }
    let ro_unknown = suggest_ssh_alternatives_with_mode(
        &many_cfg,
        "\u{001B}[31m\n\t",
        "hôte SSH inconnu : 'missing'",
        &[],
        true,
    );
    assert!(
        ro_unknown
            .iter()
            .any(|s| s.contains("h0") && s.contains("h5") && !s.contains("h6") && !s.contains("h7"))
    );
    assert!(ro_unknown.iter().any(|s| s.contains("/etc/malo/malo.toml")));
    assert!(ro_unknown.iter().all(|s| !s.contains("malo ssh host add")));

    let rw_blank = suggest_ssh_alternatives(
        &empty_cfg,
        "\u{001B}[31m\n\t",
        "hôte SSH inconnu : ''",
        &[],
    );
    assert!(rw_blank.iter().any(|s| s.contains("<alias>")));
    assert!(rw_blank.iter().all(|s| !s.contains('\u{001B}')));

    let no_tags = suggest_ssh_alternatives(
        &empty_cfg,
        "#missing",
        "aucun hôte SSH trouvé pour le tag #missing",
        &[],
    );
    assert!(
        no_tags
            .iter()
            .any(|s| s.contains("Aucun tag SSH n'est déclaré"))
    );

    let mut tag_cfg = SshConfig::default();
    let mut h = SshHost::simple(
        "box".to_owned(),
        Environment::Dev,
        "box.example.invalid".to_owned(),
    );
    h.tags = vec!["\u{001B}[31mweb".to_owned(), "web".to_owned()];
    tag_cfg.hosts.push(h);
    let clean_tags = suggest_ssh_alternatives(
        &tag_cfg,
        "#nope",
        "aucun hôte SSH trouvé pour le tag #nope",
        &[],
    );
    assert_eq!(clean_tags.len(), 1);
    assert_eq!(clean_tags[0].matches("#web").count(), 1);
    assert!(!clean_tags[0].contains('\u{001B}'));

    let mut capped_tag_cfg = SshConfig::default();
    let mut ch = SshHost::simple(
        "box".to_owned(),
        Environment::Dev,
        "box.example.invalid".to_owned(),
    );
    ch.tags = (0..10).map(|i| format!("t{i}")).collect();
    capped_tag_cfg.hosts.push(ch);
    let capped_tags = suggest_ssh_alternatives(
        &capped_tag_cfg,
        "#nope",
        "aucun hôte SSH trouvé pour le tag #nope",
        &[],
    );
    assert!(capped_tags[0].contains("#t0"));
    assert!(capped_tags[0].contains("#t7"));
    assert!(!capped_tags[0].contains("#t8"));
    assert!(!capped_tags[0].contains("#t9"));

    let ambig = suggest_ssh_alternatives(&many_cfg, "h", "préfixe SSH 'h' ambigu (h0, h1)", &[]);
    assert_eq!(ambig.len(), 1);
    assert!(ambig[0].contains("Relancez avec l'un des alias exacts"));
}

#[test]
fn suggest_ssh_alternatives_handles_prod_branches_and_allowlist() {
    let mut cfg = sample_ssh_config();

    let interactive = suggest_ssh_alternatives(
        &cfg,
        "prod",
        "session interactive interdite sur PROD",
        &[],
    );
    assert!(
        interactive
            .iter()
            .any(|s| s.contains("allow_prod_approved = true"))
    );
    assert!(
        interactive
            .iter()
            .any(|s| s.contains("malo ssh host show prod"))
    );
    assert!(
        interactive
            .iter()
            .all(|s| !s.contains("allow_prod_readonly"))
    );

    for op_reason in [
        "tunnel SSH interdit sur PROD",
        "pivot interdit sur PROD",
        "scp interdit sur PROD",
        "ssh-copy-id interdit sur PROD",
    ] {
        let alts = suggest_ssh_alternatives(&cfg, "prod", op_reason, &[]);
        assert!(
            alts.iter()
                .any(|s| s.contains("même si `allow_prod_readonly = true`")),
            "missing non-allowlist guidance for: {op_reason}"
        );
    }

    cfg.prod_readonly_allowlist.clear();
    let empty_allowlist = suggest_ssh_alternatives(
        &cfg,
        "prod",
        "commande #1 non autorisée sur PROD (liste blanche lecture seule stricte)",
        &["ls".to_owned()],
    );
    assert!(
        empty_allowlist
            .iter()
            .any(|s| s.contains("liste blanche actuelle : aucune"))
    );
    assert!(
        empty_allowlist
            .iter()
            .any(|s| s.contains("allow_prod_readonly = true"))
    );
    assert!(
        empty_allowlist
            .iter()
            .any(|s| s.contains("allow_prod_approved = true"))
    );

    cfg.prod_readonly_allowlist = (0..8).map(|i| format!("\u{001B}[32mcmd{i}")).collect();
    let dirty_allowlist = suggest_ssh_alternatives(
        &cfg,
        "prod",
        "hôte 'prod' en environnement PROD : bloqué par défaut",
        &["ls".to_owned()],
    );
    let line = dirty_allowlist
        .iter()
        .find(|s| s.contains("liste blanche actuelle :"))
        .map(String::as_str)
        .unwrap_or("");
    assert!(line.contains("cmd0"));
    assert!(line.contains("cmd5"));
    assert!(!line.contains("cmd6"));
    assert!(!line.contains('\u{001B}'));
}

#[test]
fn suggest_ssh_alternatives_covers_command_families() {
    let cfg = sample_ssh_config();
    let cases = [
        ("timeout 5 uptime", "Retirez le wrapper 'timeout'"),
        ("nohup uptime", "Retirez le wrapper 'nohup'"),
        ("gzip app.log", "tar -tzf"),
        ("7z l archive.7z", "malo ssh cp dev:/chemin/archive"),
        ("make build", "lanceurs globaux de build/déploiement"),
        ("ansible-playbook site.yml", "lanceurs globaux"),
        ("openssl x509 -in cert.pem", "interactive/système"),
        ("tmux ls", "interactive/système"),
        ("export FOO=1", "interactive/système"),
        ("sudo id", "malo ssh connect dev"),
        ("doas id", "L'élévation de privilèges"),
        ("psql mydb", "malo ssh tunnel dev"),
        ("mariadb mydb", "malo ssh tunnel dev"),
        ("vim app.conf", "head -n 100"),
        ("less app.log", "malo ssh cp dev:/chemin"),
        ("xargs echo", "find <dossier> -maxdepth 3 | grep <motif>"),
        ("find . -delete", "find <dossier> -maxdepth 3 | grep <motif>"),
        ("env", "malo vault exec"),
        ("docker exec app sh", "docker ps"),
        ("kubectl exec pod -- sh", "kubectl get"),
        ("curl http://127.0.0.1:8080/", "malo ssh tunnel dev"),
        ("wget http://127.0.0.1:8080/", "malo ssh cp"),
        ("scp a dev:/tmp/a", "malo ssh cp"),
        ("rsync -e sh a b", "malo ssh cp"),
        ("ssh dev uptime", "malo ssh exec --host dev"),
        ("sshm dev", "malo ssh ping --host dev"),
        ("git -c core.pager=id log", "-- cd <dir> -- git"),
        ("tar -I sh -xf a.tar", "--force-local"),
        ("cpio --rsh-command=sh -o", "--force-local"),
        ("sed -f script.sed app.log", "sed -n 1,50p fichier.log"),
        ("zip -T -TT sh a.zip b", "unzip -l"),
        ("cmake -E echo hi", "`-E`/`-P`"),
        ("uv run script.py", "`uv run`"),
    ];
    for (cmd, needle) in cases {
        let alts = suggest_ssh_alternatives(
            &cfg,
            "dev",
            "commande #1 bloquée",
            &[cmd.to_owned()],
        );
        assert!(
            alts.iter().any(|s| s.contains(needle)),
            "expected '{needle}' for '{cmd}', got: {alts:?}"
        );
    }

    let from_reason = suggest_ssh_alternatives(
        &cfg,
        "dev",
        "commande/interpréteur/wrapper interdit : '/usr/bin/bash'",
        &[],
    );
    assert!(from_reason.iter().any(|s| s.contains("malo ssh cp")));
}

#[test]
fn suggest_ssh_alternatives_handles_pattern_alts_caps_and_raw_mode() {
    let mut cfg = sample_ssh_config();

    let jump = suggest_ssh_alternatives(&cfg, "dev", "boucle de rebonds SSH ProxyJump", &[]);
    assert!(jump.iter().any(|s| s.contains("1..=65535")));
    assert!(jump.iter().any(|s| s.contains("jump_host")));
    assert!(jump.iter().any(|s| s.contains("malo ssh host show dev")));

    for scp_err in [
        "copie distant-à-distant interdite",
        "aucun hôte distant spécifié",
        "chemin distant scp invalide",
    ] {
        let alts = suggest_ssh_alternatives(&cfg, "dev", scp_err, &[]);
        assert!(
            alts.iter().any(|s| s.contains("./mon:fichier")),
            "missing scp hint for: {scp_err}"
        );
    }

    let empty_cmd = suggest_ssh_alternatives(&cfg, "dev", "commande ssh vide", &[]);
    assert!(empty_cmd.iter().any(|s| s.contains("Syntaxe de lot")));

    let dev_cap = suggest_ssh_alternatives(&cfg, "dev", "trop de commandes (11 > plafond 10)", &[]);
    assert!(
        dev_cap
            .iter()
            .any(|s| s.contains("max 10 commandes, max 1500 caractères au total"))
    );

    let unknown_cap = suggest_ssh_alternatives(
        &cfg,
        "unknown_alias",
        "longueur totale excessive (1200 > plafond 1000)",
        &[],
    );
    assert!(
        unknown_cap
            .iter()
            .any(|s| s.contains("max 5 commandes, max 1000 caractères au total"))
    );

    let assign = suggest_ssh_alternatives(
        &cfg,
        "dev",
        "préfixe d'affectation d'environnement interdit",
        &[],
    );
    assert!(assign.iter().any(|s| s.contains("malo vault exec")));

    let quote = suggest_ssh_alternatives(&cfg, "dev", "guillemet non fermé", &[]);
    assert!(
        quote
            .iter()
            .any(|s| s.contains("aucun guillemet dans le nom"))
    );

    let or_pipe = suggest_ssh_alternatives(
        &cfg,
        "dev",
        "pipe invalide ou double '||' interdit",
        &[],
    );
    assert!(or_pipe.iter().any(|s| s.contains("pas `||`")));

    let meta = suggest_ssh_alternatives(&cfg, "dev", "métacaractère shell interdit : '*'", &[]);
    assert!(meta.iter().any(|s| s.contains("grep -e a -e b")));
    assert!(meta.iter().any(|s| s.contains("malo ssh cp")));

    let dev_tcp = suggest_ssh_alternatives(
        &cfg,
        "dev",
        "commande bloquée",
        &["cat /dev/tcp/127.0.0.1/80".to_owned()],
    );
    assert!(dev_tcp.iter().any(|s| s.contains("ss -tlnp")));
    assert!(dev_tcp.iter().any(|s| s.contains("malo ssh tunnel dev")));

    let fallback = suggest_ssh_alternatives(&cfg, "dev\u{001B}[31m\u{202E}", "erreur autre", &[]);
    assert_eq!(fallback.len(), 3);
    assert!(
        fallback
            .iter()
            .any(|s| s.contains("allow_raw_approved = true"))
    );
    assert!(
        fallback
            .iter()
            .all(|s| !s.contains('\u{001B}') && !s.contains('\u{202E}'))
    );

    let already_raw = suggest_ssh_alternatives(
        &cfg,
        "dev",
        "commande #1 bloquée (même en mode raw approuvé) : encodage",
        &[],
    );
    assert!(
        already_raw
            .iter()
            .all(|s| !s.contains("allow_raw_approved = true"))
    );

    cfg.allow_raw_approved = true;
    let raw_enabled = suggest_ssh_alternatives(&cfg, "dev", "erreur autre", &[]);
    assert_eq!(raw_enabled.len(), 2);
    assert!(
        raw_enabled
            .iter()
            .all(|s| !s.contains("allow_raw_approved = true"))
    );

    let capped = suggest_ssh_alternatives(
        &cfg,
        "dev",
        "commandes multiples bloquées",
        &[
            "nc 127.0.0.1 80".to_owned(),
            "curl http://127.0.0.1/".to_owned(),
            "sudo id".to_owned(),
            "bash -c id".to_owned(),
        ],
    );
    assert!(capped.len() <= 6);
    let mut dedup = capped.clone();
    dedup.sort();
    dedup.dedup();
    assert_eq!(dedup.len(), capped.len());
}
