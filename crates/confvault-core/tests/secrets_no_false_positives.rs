use confvault_core::{Drivers, secrets};

#[test]
fn masking_leaves_password_settings_alone_and_hides_values() {
    let d = Drivers::builtin().unwrap();
    // (driver, line, must_change)
    let cases: &[(&str, &str, bool)] = &[
        (
            "dell_os10",
            "username admin password <removed> role sysadmin",
            false,
        ),
        ("dell_os10", "password-attributes min-length 9", false),
        ("dell_os9", "service password-encryption", false),
        ("cisco_sb", "passwords complexity enable", false),
        ("cisco_sb", "ip ssh password-auth", false),
        (
            "ruckus_icx",
            "aaa authentication login default radius local",
            false,
        ),
        (
            "extreme_exos",
            "configure account admin password-policy min-length 8",
            false,
        ),
        ("extreme_exos", "configure snmp sysName \"sw1\"", false),
        ("extreme_voss", "radius enable", false),
        ("hpe_comware", " password-recovery enable", false),
        ("hpe_comware", "local-user admin class manage", false),
        ("hpe_comware", " authentication-mode scheme", false),
        (
            "checkpoint_gaia",
            "set password-controls complexity 2",
            false,
        ),
        ("checkpoint_gaia", "set user admin shell /etc/cli.sh", false),
        (
            "vyos",
            "set system login user vyos authentication public-keys k1 type 'ssh-ed25519'",
            false,
        ),
        (
            "vyos",
            "set policy community-list 10 rule 10 action 'permit'",
            false,
        ),
        ("nokia_sros", "            password", false),
        (
            "nokia_sros",
            "        authentication-order radius tacplus local",
            false,
        ),
        (
            "nokia_sros_md",
            "            password-complexity-rules {",
            false,
        ),
        (
            "cumulus_linux",
            "nv set system aaa user cumulus role system-admin",
            false,
        ),
        ("alliedtelesis_awplus", "service password-encryption", false),
        (
            "alliedtelesis_awplus",
            "aaa authentication login default group radius local",
            false,
        ),
        ("cisco_nxos", "no password strength-check", false),
        ("cisco_ios", "password encryption aes", false),
        ("cisco_ios", "no service password-recovery", false),
        ("cisco_ios", " login authentication VTY", false),
        ("cisco_ios", " transport input ssh", false),
        (
            "cisco_ios",
            "aaa authentication enable default group TAC enable",
            false,
        ),
        (
            "cisco_ios",
            "crypto pki trustpoint TP-self-signed-1234",
            false,
        ),
        ("cisco_ios", " ppp chap hostname r1", false),
        ("aruba_aoss", "password minimum-length 8", false),
        ("aruba_aoss", "password configuration-control", false),
        ("aruba_aoss", "password aging 90", false),
        ("aruba_aoss", "password manager", false),
        ("aruba_aoscx", "password complexity", false),
        (
            "juniper_junos",
            "    authentication-order [ radius password ];",
            false,
        ),
        ("juniper_junos", "        password {", false),
        ("juniper_junos", "            minimum-length 10;", false),
        (
            "juniper_junos",
            "            encrypted-password \"$6$abc\"; ## SECRET-DATA",
            true,
        ),
        ("juniper_junos", "    plain-text-password;", false),
        ("fortinet_fortios", "    set auth-type password", false),
        ("fortinet_fortios", "    set authmethod psk", false),
        ("fortinet_fortios", "config system password-policy", false),
        (
            "fortinet_fortios",
            "    set admin-lockout-threshold 3",
            false,
        ),
        ("paloalto_panos", "      password-complexity {", false),
        ("paloalto_panos", "        enabled yes;", false),
        ("huawei_vrp", " authentication-mode aaa", false),
        ("huawei_vrp", " password-control login-attempt 3", false),
        (
            "arista_eos",
            "username admin privilege 15 role network-admin secret sha512 $6$xyz",
            true,
        ),
        ("arista_eos", "management api http-commands", false),
        (
            "pfsense",
            "\t\t\t<bcrypt-hash>$2y$10$abc</bcrypt-hash>",
            true,
        ),
        (
            "pfsense",
            "\t\t<prv>LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0t</prv>",
            true,
        ),
        ("pfsense", "\t\t<password>s3cret</password>", true),
        ("pfsense", "\t\t<passwordenc>off</passwordenc>", false),
        ("pfsense", "\t\t<keylength>2048</keylength>", false),
        (
            "pfsense",
            "\t\t<descr><![CDATA[password policy]]></descr>",
            false,
        ),
        (
            "pfsense",
            "\t\t<authorizedkeys>c3NoLWVkMjU1MTk=</authorizedkeys>",
            false,
        ),
        ("opnsense", "<pre-shared-key>abc123</pre-shared-key>", true),
        (
            "opnsense",
            "<ldap_bindpw><![CDATA[p<a>ss]]></ldap_bindpw>",
            true,
        ),
        ("paloalto_panos_api", "<phash>$5$abc</phash>", true),
        ("paloalto_panos_api", "<key>-AQ==abc=</key>", true),
        (
            "paloalto_panos_api",
            "<password-complexity><enabled>yes</enabled></password-complexity>",
            false,
        ),
        ("arista_eos_eapi", "snmp-server community public ro", true),
        (
            "netconf",
            "      <encrypted-password>$6$abc</encrypted-password>",
            true,
        ),
        (
            "netconf",
            "<secret><type>9</type><secret>$9$abc</secret></secret>",
            true,
        ),
        ("netconf", "    <host-name>r1</host-name>", false),
        (
            "mikrotik_routeros",
            "/user group add name=read policy=local,telnet,ssh,read,password",
            false,
        ),
        (
            "mikrotik_routeros",
            "/ip service set telnet disabled=yes",
            false,
        ),
        ("f5_tmos", "    password-memory 0", false),
        ("f5_tmos", "auth password-policy {", false),
        ("cisco_aireos", "config passwd-cleartext disable", false),
        (
            "cisco_ios",
            "banner motd ^C Authorised users only. Your password is personal. ^C",
            false,
        ),
        (
            "cisco_ios",
            "username bk privilege 15 password 0 Plain1",
            true,
        ),
        (
            "cisco_nxos",
            "username admin password 5 $5$abc role network-admin",
            true,
        ),
    ];
    let mut bad = vec![];
    for (n, line, must) in cases {
        let drv = d.get(n).unwrap();
        let out = secrets::mask(Some(&drv), line);
        let changed = out != *line;
        let warn = secrets::find_unmasked(&out);
        if changed != *must {
            bad.push(format!(
                "{} {n}: {line:?} -> {out:?}",
                if *must { "MISSED" } else { "FALSE+" }
            ));
        }
        if !*must && !warn.is_empty() {
            bad.push(format!("FALSE WARN {n}: {line:?} {warn:?}"));
        }
    }
    assert!(bad.is_empty(), "\n{}", bad.join("\n"));
}

#[test]
fn new_drivers_hide_secrets_but_keep_settings() {
    let d = Drivers::builtin().unwrap();
    let cases: &[(&str, &str, bool)] = &[
        ("opengear", "auth.password_enabled=true", false),
        (
            "opengear",
            "services.ssh.password_authentication=true",
            false,
        ),
        ("opengear", "snmpd.community_enabled=false", false),
        ("opengear", "users[0].hashed_password=\"$6$a\\\"b$c\"", true),
        ("opengear", "config.system.snmp.community_enabled on", false),
        ("opengear", "config.users.user1.keyboard us", false),
        ("opengear", "config.system.ssh.keytype rsa", false),
        (
            "opengear",
            "config.ipsec.tunnels.tunnel1.secret S3cr3t",
            true,
        ),
        ("opengear", "config.system.snmp.privpassword Pr1v", true),
        ("siemens_ruggedcom_rox", "snmp community public", true),
        ("siemens_ruggedcom_rox", "  community 65000:100", false),
        (
            "siemens_ruggedcom_ros",
            "#\n# SNMP Users\n#\nName, IP Address, Auth Protocol, Auth Key, Priv Protocol, Priv Key\n\"u1\", 10.0.0.1, HMACSHA, \"Ak1\", CBC-DES, \"Pk1\"\n",
            true,
        ),
        (
            "siemens_ruggedcom_ros",
            "#\n# System Identification\n#\nSystem Name, Location, Contact\n\"sw1\", \"Community Hall\", \"ops\"\n\"sw2\", \"x\", \"y\"\n",
            false,
        ),
        (
            "siemens_ruggedcom_ros",
            "#\n# Passwords\n#\nAuth Type, Admin Password\n Local, Adm1\n",
            true,
        ),
    ];
    let mut bad = vec![];
    for (n, line, must) in cases {
        let out = secrets::mask(Some(&d.get(n).unwrap()), line);
        let changed = out != *line;
        if changed != *must {
            bad.push(format!(
                "{} {n}: {line:?} -> {out:?}",
                if *must { "MISSED" } else { "FALSE+" }
            ));
        }
        let w = secrets::find_unmasked(&out);
        if !w.is_empty() {
            bad.push(format!("WARN {n}: {out:?} {w:?}"));
        }
        if *must
            && (out.contains("Adm1")
                || out.contains("S3cr3t")
                || out.contains("Pr1v")
                || out.contains("Ak1")
                || out.contains("b$c"))
        {
            bad.push(format!("LEAK {n}: {out:?}"));
        }
    }
    assert!(bad.is_empty(), "\n{}", bad.join("\n"));
}

/// The XML drivers keep their output valid XML: exactly this text.
#[test]
fn xml_drivers_replace_with_an_escaped_marker() {
    let d = Drivers::builtin().unwrap();
    for name in ["pfsense", "opnsense", "paloalto_panos_api", "netconf"] {
        let driver = d.get(name).unwrap();
        let out = secrets::mask(
            Some(&driver),
            "<a>\n  <password>s3cret</password>\n  <x><![CDATA[keep]]></x>\n</a>\n",
        );
        assert_eq!(
            out, "<a>\n  <password>&lt;removed&gt;</password>\n  <x><![CDATA[keep]]></x>\n</a>\n",
            "{name}"
        );
    }
}
