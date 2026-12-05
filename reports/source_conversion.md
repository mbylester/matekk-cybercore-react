# Phase 4 source conversion

This report records the approved conversion of every Phase 3 `migrated` source into a Sigma-backed runtime rule. Detection conditions, rule IDs, and numeric severity are preserved. Alert evidence is authored by the Sigma loader and may include additional normalized fields.

## Summary

| Metric | Value |
| --- | ---: |
| Sources converted | 51 |
| Sigma YAML files generated | 51 |
| Converted single-event matchers | 19 |
| Converted Python correlation configs | 2 |
| Converted sequence/first-seen rules | 29 |
| Converted heartbeat rules | 1 |
| Curated Sigma rules unchanged | 473 |
| Total runtime rule identities | 524 |
| Fixture match snapshot sha256 | `2bed6cd5f7270cb70fa426f83616b32f32a4c6159180ef73ba20f09bd1b3ee00` |

## Reconciliation

- in = migrated + merged + quarantined
- in = 51
- migrated = 51
- merged = 0
- quarantined = 0

## Conversions

| Rule | Source | Runtime type | Tactic | Level | Techniques | Sigma path | Logic sha256 |
| ---: | --- | --- | --- | ---: | --- | --- | --- |
| 1100 | Python correlation | count/group correlation | credential_access | 10 | T1110.001 | `backend/app/rules/sigma_converted/credential_access/1100_ssh_brute_force_repeated_failures_from_same_source.yml` | `43b6f224b8cba3f66253cf6710990fecdb7295badf17d0cec64ced8ae140f51a` |
| 1201 | Python correlation | failure-to-success correlation | credential_access | 10 | T1110.001 | `backend/app/rules/sigma_converted/credential_access/1201_repeated_windows_logon_failures_followed_by_success.yml` | `aa041e7483a174e870d26b42fca82ac05431a420be5a6ea2ae979abf3c155495` |
| 5001 | Python built-in | single-event matcher | execution | 6 | T1053.003 | `backend/app/rules/sigma_converted/execution/5001_cron_persistence_modification.yml` | `b5af8729a33a4dcb6a7374302f7d6fd364aae5af0ebac22e4d3f8710900701d5` |
| 5002 | Python built-in | single-event matcher | persistence | 7 | T1543.002 | `backend/app/rules/sigma_converted/persistence/5002_systemd_unit_file_creation.yml` | `cfd4190efd1d3650a43686f27e88dd555343ab20cc6dfc92c8208643c21c60d0` |
| 5003 | Python built-in | single-event matcher | persistence | 8 | T1546.003 | `backend/app/rules/sigma_converted/persistence/5003_wmi_persistence_subscription.yml` | `68f6a1013f60948e99d0ec41c311d9e3b61ddaa37b7af28cb23d9325eebc9046` |
| 5004 | Python built-in | single-event matcher | persistence | 7 | T1547.001 | `backend/app/rules/sigma_converted/persistence/5004_registry_run_key_modification.yml` | `9660b852ce8b272532d4f6338e8443eea810238e1969151808fd4901a029cc19` |
| 5005 | Python built-in | single-event matcher | persistence | 6 | T1547.001 | `backend/app/rules/sigma_converted/persistence/5005_startup_folder_modification.yml` | `31e8f1957c2518a968050e3e8b226dceb9faad8a0ac225a4457f90391b93f04b` |
| 5006 | Python built-in | single-event matcher | defense_evasion | 9 | T1548.002 | `backend/app/rules/sigma_converted/defense_evasion/5006_uac_bypass_via_fodhelper.yml` | `1814ab38bd45503b4b092f54144d73cea302eb2df8bb7fbb551d531a7bf62cec` |
| 5007 | Python built-in | single-event matcher | defense_evasion | 8 | T1134 | `backend/app/rules/sigma_converted/defense_evasion/5007_token_manipulation_impersonation.yml` | `4c30bb15d3b7c44acc13fb174cf86c256229e1b0a5f032d186b6174f9ad7beba` |
| 5008 | Python built-in | single-event matcher | credential_access | 9 | T1003.001 | `backend/app/rules/sigma_converted/credential_access/5008_lsass_memory_dump.yml` | `6ecff8aa41ad1beb763a4b75df9314793e9ed485abb9c7a05173407182ee45b4` |
| 5010 | Python built-in | single-event matcher | credential_access | 7 | T1558.003 | `backend/app/rules/sigma_converted/credential_access/5010_kerberoasting_tooling.yml` | `4254d7e75571e2b8f76757f27058534fde98c156cb3746beef044192328367a5` |
| 5011 | Python built-in | single-event matcher | discovery | 6 | T1087 | `backend/app/rules/sigma_converted/discovery/5011_discovery_burst_net_nltest_whoami.yml` | `ca9d5be76d8de107994d923ffc7885a8b018477f80ac0368958f7d69c87b9ee8` |
| 5012 | Python built-in | single-event matcher | execution | 7 | T1569.002 | `backend/app/rules/sigma_converted/execution/5012_psexec_remote_execution.yml` | `73d44ff2638a6c1fd0da71b30dfcdfa387d513c0f6b8e58d4829c656f9b7062a` |
| 5013 | Python built-in | single-event matcher | lateral_movement | 7 | T1021.006 | `backend/app/rules/sigma_converted/lateral_movement/5013_winrm_remote_execution.yml` | `e997c6135f59e94aba5de48107aec27308665d5906b5ca381b1a9ded35e00be2` |
| 5014 | Python built-in | single-event matcher | lateral_movement | 6 | T1021.001 | `backend/app/rules/sigma_converted/lateral_movement/5014_rdp_session_initiation.yml` | `079210ba15687a3080fca16f1776fdbd054bdf590430e23013a74197cb536ad3` |
| 5015 | Python built-in | single-event matcher | impact | 8 | T1490 | `backend/app/rules/sigma_converted/impact/5015_shadow_copy_deletion.yml` | `e434c447a47352c183a9d28d49e874953f96fc3b3c8cfe9013064283e0f22d59` |
| 5016 | Python built-in | single-event matcher | impact | 9 | T1486 | `backend/app/rules/sigma_converted/impact/5016_mass_file_encryption_indicator.yml` | `70a1d129a3b966151a9bccbe62407e892854ba17841cea24093a6e1d37c72615` |
| 5017 | Python built-in | single-event matcher | impact | 7 | T1489 | `backend/app/rules/sigma_converted/impact/5017_service_stop_for_impact.yml` | `ea69025a458cf558742a6c496abb85708085e25bb702d1ddb9781d9a462a2dd7` |
| 5018 | Python built-in | single-event matcher | collection | 6 | T1560 | `backend/app/rules/sigma_converted/collection/5018_archive_then_upload.yml` | `befc3fb89a2a19df5eef381968c81f359139bd8db0c94c967abc22e8efe32235` |
| 5019 | Python built-in | single-event matcher | command_and_control | 6 | T1071.004 | `backend/app/rules/sigma_converted/command_and_control/5019_dns_anomaly_beaconing.yml` | `0e0fe8ec03d45cc715650541ff7bcba473fb91afab66cf34c3f7533fc8bc7107` |
| 5020 | Python built-in | single-event matcher | credential_access | 6 | T1552.001 | `backend/app/rules/sigma_converted/credential_access/5020_credential_file_access.yml` | `47e64dfbe11f43e1bd229b5f825b0d3f4730721a05323a41f8c4477a2761d027` |
| 9201 | YAML correlation | ordered sequence | execution | 13 | T1059.001, T1053.005 | `backend/app/rules/sigma_converted/execution/9201_office_execution_followed_by_download_and_scheduled_task.yml` | `58aced56be4cda72fab123ab86277832b45db3254292fa5d2a2e18e7f2099ddc` |
| 9202 | YAML correlation | first-seen correlation | defense_evasion | 6 | T1218 | `backend/app/rules/sigma_converted/defense_evasion/9202_first_rule_matched_use_of_a_suspicious_windows_utility_on_host.yml` | `81880f039db384374ea5ee8444ea7e209d1ed352c30359c50e81c564f4e6284a` |
| 9203 | YAML correlation | ordered sequence | defense_evasion | 13 | T1112, T1053 | `backend/app/rules/sigma_converted/defense_evasion/9203_suspicious_registry_modification_followed_by_untrusted_scheduled_task.yml` | `cf3a25b3e85ebdeb4be96aa780d1732d6410b0e9a0211da1564e47e09745cfe2` |
| 9204 | YAML correlation | ordered sequence | defense_evasion | 14 | T1548, T1562.002 | `backend/app/rules/sigma_converted/defense_evasion/9204_uac_elevation_bypass_followed_by_event_logging_tampering.yml` | `ffecc3d640685f5bfe24e6b458e7fbfa571e2990baf78119349b71a5932e20dc` |
| 9205 | YAML correlation | ordered sequence | execution | 13 | T1059.001, T1021 | `backend/app/rules/sigma_converted/execution/9205_powershell_win32_api_abuse_followed_by_scripted_remote_lateral_movement.yml` | `b39d3b191e3207514a7a52579ecf2d8cd8c780dcb0827299a16e8aae1e9112af` |
| 9206 | YAML correlation | ordered sequence | discovery | 13 | T1482, T1047 | `backend/app/rules/sigma_converted/discovery/9206_domain_trust_discovery_followed_by_wmi_execution.yml` | `3925b8121473e7f467090e9795827b7a98a7d98b2ff0b43d7b0f5c612498931e` |
| 9207 | YAML correlation | ordered sequence | discovery | 14 | T1201, T1558.004 | `backend/app/rules/sigma_converted/discovery/9207_password_policy_discovery_followed_by_as_rep_roasting.yml` | `fcb21fcd04cf3203a2baf21a79750e7857075a2d9b3f92c8db0116e5a6aae86f` |
| 9208 | YAML correlation | ordered sequence | command_and_control | 14 | T1105, T1543.003 | `backend/app/rules/sigma_converted/command_and_control/9208_ingress_tool_transfer_followed_by_suspicious_windows_service_persistence.yml` | `976bafdb3f8870722adb4f2e992259fa1e20fe4c255a3c74110edb12fd463813` |
| 9209 | YAML correlation | ordered sequence | defense_evasion | 13 | T1553.005, T1127 | `backend/app/rules/sigma_converted/defense_evasion/9209_mark_of_the_web_bypass_followed_by_developer_utility_proxy_execution.yml` | `dd957734844d030a68c19f55735765ef2a78c242e08d7ea43148886aab1430f3` |
| 9210 | YAML correlation | ordered sequence | defense_evasion | 14 | T1134.002, T1134.005 | `backend/app/rules/sigma_converted/defense_evasion/9210_token_impersonation_escalation_followed_by_sid_history_injection.yml` | `281f311a028bae1a95170a91f6f16b909eda503a83e52cc8bd5e3899973a7cd6` |
| 9211 | YAML correlation | ordered sequence | defense_evasion | 14 | T1553.006, T1574.011 | `backend/app/rules/sigma_converted/defense_evasion/9211_code_signing_policy_tampering_followed_by_service_registry_hijack.yml` | `6d7aa8ade11c2b92d0548c70f1bf163014afd792bb0936e26f04d772a428fda3` |
| 9212 | YAML correlation | ordered sequence | credential_access | 14 | T1649, T1037.003 | `backend/app/rules/sigma_converted/credential_access/9212_adcs_certificate_theft_tooling_followed_by_logon_script_modification.yml` | `4be22faab9661544b9f47cb1e3c09e7e7f097e538aa94bab7bb479ed2ddeffad` |
| 9213 | YAML correlation | ordered sequence | collection | 13 | T1560.002, T1041 | `backend/app/rules/sigma_converted/collection/9213_scripted_archive_staging_followed_by_outbound_transfer.yml` | `4000176a50504b4f3dddb2c75782f75b55959c0b0cfc5de8afd6b90f4c508949` |
| 9214 | YAML correlation | ordered sequence | defense_evasion | 14 | T1134.003, T1202 | `backend/app/rules/sigma_converted/defense_evasion/9214_token_impersonation_followed_by_indirect_lolbin_execution.yml` | `12f096ee5fb47ee75a6fd7a63cb22d1cd7b561423691b0585b136dd0f9b7397d` |
| 9215 | Hardcoded correlation | heartbeat watchdog | defense_evasion | 13 | T1562.006 | `backend/app/rules/sigma_converted/defense_evasion/9215_heartbeat_gated_telemetry_silence_possible_etw_sysmon_blinding.yml` | `d51803602d8d46d4013f31ddd18ed88ad8329b1c98b827280eba36e8df33555a` |
| 9216 | YAML correlation | ordered sequence | defense_evasion | 14 | T1562.002, T1529 | `backend/app/rules/sigma_converted/defense_evasion/9216_defense_evasion_followed_by_forced_system_shutdown_reboot.yml` | `b45163e8e8492967b2ba979c031a094f9fb4efee84be9b7ca26d73e6630c1c2b` |
| 9217 | YAML correlation | ordered sequence | defense_evasion | 13 | T1202, T1070.009 | `backend/app/rules/sigma_converted/defense_evasion/9217_indirect_lolbin_execution_followed_by_clearing_persistence.yml` | `4ff9bf4001e229b0f1238dc93a734ea5124582787e164ffe695fefc9421942ab` |
| 9218 | YAML correlation | ordered sequence | defense_evasion | 14 | T1134.003, T1021.005 | `backend/app/rules/sigma_converted/defense_evasion/9218_token_impersonation_followed_by_untrusted_vnc_lateral_movement.yml` | `5285a0979a0264b2facc1ce315312287c7a970a1d5b463d991ff57358f82a394` |
| 9219 | YAML correlation | ordered sequence | collection | 13 | T1560.003, T1041 | `backend/app/rules/sigma_converted/collection/9219_custom_encrypted_blob_staging_followed_by_outbound_transfer.yml` | `8344963822b92c2315f8536a2b24934bc992644127b1c65c025b377f021a9639` |
| 9220 | YAML correlation | ordered sequence | defense_evasion | 14 | T1221, T1204.002 | `backend/app/rules/sigma_converted/defense_evasion/9220_office_outbound_template_fetch_followed_by_suspicious_child_execution.yml` | `5fb3622ed03fedd2a1349078a5b12a72517921c81c6a1377aaa5dba18b47f6c0` |
| 9221 | YAML correlation | ordered sequence | defense_evasion | 13 | T1036.003, T1070.007 | `backend/app/rules/sigma_converted/defense_evasion/9221_system_utility_masquerade_copy_followed_by_network_history_clearing.yml` | `cea1c03c9947c9f68c7c33961fb1e99666640daeb5edad0c5c4885d54ba146b1` |
| 9222 | YAML correlation | ordered sequence | collection | 13 | T1115, T1041 | `backend/app/rules/sigma_converted/collection/9222_clipboard_data_harvesting_followed_by_outbound_script_connection.yml` | `1cf26554b1228c31eec0788c01af02692df546acd36442c123880ca6aa597039` |
| 9223 | YAML correlation | ordered sequence | discovery | 14 | T1615, T1484.001 | `backend/app/rules/sigma_converted/discovery/9223_group_policy_discovery_followed_by_gpo_abuse.yml` | `49eacbd77372b11b5492c9da1d36c23273a8006013bf5ee3739ee6c3a81094ea` |
| 9224 | YAML correlation | ordered sequence | collection | 13 | T1005, T1074.001 | `backend/app/rules/sigma_converted/collection/9224_bulk_local_file_read_followed_by_local_data_staging.yml` | `904ba0524fcc728e4a49cb6f4ebfd7e55229b7f1c11a7dbd66a1f608b96abecb` |
| 9225 | YAML correlation | ordered sequence | collection | 13 | T1025, T1074 | `backend/app/rules/sigma_converted/collection/9225_removable_media_access_followed_by_data_staging.yml` | `82ad71de44403a8e1a92057c2ec65d191f5141f757f8a5accee9e8886b344029` |
| 9226 | YAML correlation | ordered sequence | collection | 13 | T1039, T1074.001 | `backend/app/rules/sigma_converted/collection/9226_network_share_access_followed_by_local_data_staging.yml` | `a06117e39474262a4e38579513636afca2c3827ecd75db800c7f432b038c0170` |
| 9227 | YAML correlation | ordered sequence | collection | 14 | T1056.001, T1074.001 | `backend/app/rules/sigma_converted/collection/9227_keylogger_hook_injection_followed_by_local_data_staging.yml` | `b9429f88ea468b085082bbe6e036e2bdae76f250dd3889cb4100588f42e87954` |
| 9228 | YAML correlation | ordered sequence | collection | 14 | T1056.004, T1041 | `backend/app/rules/sigma_converted/collection/9228_credential_api_hooking_followed_by_outbound_script_connection.yml` | `5c80614ecde9c339c6d0b7bd51bec836b34eb8100efd13fd893ea14a9bc0c728` |
| 9229 | YAML correlation | ordered sequence | credential_access | 14 | T1539, T1041 | `backend/app/rules/sigma_converted/credential_access/9229_browser_session_cookie_theft_followed_by_outbound_transfer.yml` | `32a3398ecccd69938db7d036095baf40aa73b6ada683dedc2260f20044f40cbe` |
| 9230 | YAML correlation | ordered sequence | defense_evasion | 14 | T1027.002, T1041 | `backend/app/rules/sigma_converted/defense_evasion/9230_yara_packed_binary_dropped_followed_by_outbound_c2_transfer.yml` | `8c104e74c959de44647a3e3c8b202269ddcfd576fc3e650904662102e5fbb7b8` |

## Runtime de-duplication

- The 19 Python regex built-ins are loaded from generated Sigma YAML.
- Python correlations 1100 and 1201 are loaded as generated Sigma-backed configs.
- The 29 sequence/first-seen correlations are loaded from generated Sigma YAML; `backend/app/rules/correlation_rules.yml` remains as an archival source only.
- Heartbeat 9215 is loaded from generated Sigma YAML and drives `check_heartbeat()`.
- Python 5009 and the five mirrored YARA rules remain merged and are not regenerated.
- Hardcoded threat-intel rule 9301 remains quarantined and is not converted.

## Verification

- Curated Sigma catalog: unchanged at 473 rules.
- Generated converted rules: 51 files in `backend/app/rules/sigma_converted/`.
- Fixture matches: unchanged from the Phase 1 baseline.
- Phase 2 and Phase 3 checks remain valid with their post-conversion modes.
- Full pytest and validator results must match the Phase 3 baseline.

## Open decisions

- 9301 quarantine disposition remains open.
- 5009 and YARA mirrors 5922-5926 remain merged pending export de-duplication review.
- Phase 2 metadata gaps for 20 curated rules remain open.
- `backend/app/rules/correlation_rules.yml` is retained for audit and may be removed in a later approved cleanup.
- Stale exported coverage artifacts and untracked lab changes are out of scope.
