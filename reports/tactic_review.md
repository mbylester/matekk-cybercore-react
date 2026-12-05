# Phase 1 tactic review

This report records every rule whose original path did not already match
the ATT&CK-derived tactic folder, every tactic tag added, and every
technique with multiple ATT&CK tactics. The primary tactic comes from
the ATT&CK `tactic` field; alternatives are informational only.

## Rules by chosen tactic

| Tactic | Rules |
| --- | ---: |
| `reconnaissance` | 12 |
| `initial_access` | 5 |
| `execution` | 42 |
| `persistence` | 70 |
| `privilege_escalation` | 2 |
| `defense_evasion` | 137 |
| `credential_access` | 70 |
| `discovery` | 35 |
| `lateral_movement` | 16 |
| `collection` | 32 |
| `command_and_control` | 21 |
| `exfiltration` | 13 |
| `impact` | 16 |
| `_quarantine` | 2 |

## Path and tactic mismatches

| Rule | Technique | Chosen tactic | Original path | Target path | State |
| ---: | --- | --- | --- | --- | --- |
| 1001 | T1110.001 | `credential_access` | `linux_ssh_authentication_failed.yml` | `credential_access/1001_linux_ssh_authentication_failed.yml` | migrated |
| 1002 | T1110.001 | `credential_access` | `linux_ssh_invalid_user.yml` | `credential_access/1002_linux_ssh_invalid_user.yml` | migrated |
| 1003 | T1021.004 | `lateral_movement` | `linux_ssh_root_login.yml` | `lateral_movement/1003_linux_ssh_root_login.yml` | migrated |
| 2001 | - | `_quarantine` | `linux_sudo_command.yml` | `_quarantine/2001_linux_sudo_command.yml` | quarantined |
| 2002 | T1548.003 | `defense_evasion` | `linux_sudo_auth_failure.yml` | `defense_evasion/2002_linux_sudo_auth_failure.yml` | migrated |
| 3002 | - | `_quarantine` | `linux_critical_system_file_changed.yml` | `_quarantine/3002_linux_critical_system_file_changed.yml` | quarantined |
| 4001 | T1059.004 | `execution` | `linux_possible_reverse_shell.yml` | `execution/4001_linux_possible_reverse_shell.yml` | migrated |
| 4002 | T1105 | `command_and_control` | `linux_download_piped_to_shell.yml` | `command_and_control/4002_linux_download_piped_to_shell.yml` | migrated |
| 4003 | T1496 | `impact` | `linux_possible_crypto_miner.yml` | `impact/4003_linux_possible_crypto_miner.yml` | migrated |
| 4004 | T1548.001 | `defense_evasion` | `linux_suid_bit_set.yml` | `defense_evasion/4004_linux_suid_bit_set.yml` | migrated |
| 4101 | T1059 | `execution` | `office_child_process.yml` | `execution/4101_office_child_process.yml` | migrated |
| 4102 | T1059.001 | `execution` | `windows_powershell_download_execute.yml` | `execution/4102_windows_powershell_download_execute.yml` | migrated |
| 4201 | T1136.001 | `persistence` | `windows_account_created.yml` | `persistence/4201_windows_account_created.yml` | migrated |
| 4202 | T1098 | `persistence` | `local_admin_membership.yml` | `persistence/4202_local_admin_membership.yml` | migrated |
| 4301 | T1059.001 | `execution` | `encoded_powershell.yml` | `execution/4301_encoded_powershell.yml` | migrated |
| 4302 | T1218 | `defense_evasion` | `lolbin_suspicious_arguments.yml` | `defense_evasion/4302_lolbin_suspicious_arguments.yml` | migrated |
| 4303 | T1003.001 | `credential_access` | `lsass_process_access.yml` | `credential_access/4303_lsass_process_access.yml` | migrated |
| 4304 | T1543.003 | `persistence` | `service_installed.yml` | `persistence/4304_service_installed.yml` | migrated |
| 4305 | T1053.005 | `execution` | `scheduled_task_created.yml` | `execution/4305_scheduled_task_created.yml` | migrated |
| 4306 | T1070.001 | `defense_evasion` | `security_log_cleared.yml` | `defense_evasion/4306_security_log_cleared.yml` | migrated |
| 5009 | T1003.002 | `credential_access` | `phase3/5009_sam_access.yml` | `credential_access/5009_sam_access.yml` | migrated |
| 5101 | T1021.001 | `lateral_movement` | `phase3/initial_access/5101_rdp_success.yml` | `lateral_movement/5101_rdp_success.yml` | migrated |
| 5102 | T1110.001 | `credential_access` | `phase3/initial_access/5102_rdp_failed.yml` | `credential_access/5102_rdp_failed.yml` | migrated |
| 5103 | T1078 | `defense_evasion` | `phase3/initial_access/5103_explicit_credentials.yml` | `defense_evasion/5103_explicit_credentials.yml` | migrated |
| 5104 | T1078 | `defense_evasion` | `phase3/initial_access/5104_new_credentials_logon.yml` | `defense_evasion/5104_new_credentials_logon.yml` | migrated |
| 5105 | T1078 | `defense_evasion` | `phase3/privilege_escalation/5105_special_privileges_logon.yml` | `defense_evasion/5105_special_privileges_logon.yml` | migrated |
| 5106 | T1098 | `persistence` | `phase3/persistence/5106_account_enabled.yml` | `persistence/5106_account_enabled.yml` | migrated |
| 5107 | T1558.003 | `credential_access` | `phase3/credential_access/5107_kerberos_rc4_ticket.yml` | `credential_access/5107_kerberos_rc4_ticket.yml` | migrated |
| 5108 | T1558.004 | `credential_access` | `phase3/credential_access/5108_kerberos_no_preauth.yml` | `credential_access/5108_kerberos_no_preauth.yml` | migrated |
| 5109 | T1047 | `execution` | `phase3/execution/5109_wmic_process_execution.yml` | `execution/5109_wmic_process_execution.yml` | migrated |
| 5110 | T1218.005 | `defense_evasion` | `phase3/execution/5110_mshta_remote_content.yml` | `defense_evasion/5110_mshta_remote_content.yml` | migrated |
| 5111 | T1218.010 | `defense_evasion` | `phase3/execution/5111_regsvr32_scriptlet.yml` | `defense_evasion/5111_regsvr32_scriptlet.yml` | migrated |
| 5112 | T1218.011 | `defense_evasion` | `phase3/execution/5112_rundll32_script_protocol.yml` | `defense_evasion/5112_rundll32_script_protocol.yml` | migrated |
| 5113 | T1218.007 | `defense_evasion` | `phase3/execution/5113_msiexec_remote_package.yml` | `defense_evasion/5113_msiexec_remote_package.yml` | migrated |
| 5114 | T1059.007 | `execution` | `phase3/execution/5114_script_host_remote_file.yml` | `execution/5114_script_host_remote_file.yml` | migrated |
| 5115 | T1218.004 | `defense_evasion` | `phase3/execution/5115_installutil_uninstall.yml` | `defense_evasion/5115_installutil_uninstall.yml` | migrated |
| 5116 | T1197 | `defense_evasion` | `phase3/execution/5116_bitsadmin_remote_transfer.yml` | `defense_evasion/5116_bitsadmin_remote_transfer.yml` | migrated |
| 5117 | T1127.001 | `defense_evasion` | `phase3/execution/5117_msbuild_project_execution.yml` | `defense_evasion/5117_msbuild_project_execution.yml` | migrated |
| 5118 | T1059 | `execution` | `phase3/execution/5118_office_spawns_script.yml` | `execution/5118_office_spawns_script.yml` | migrated |
| 5119 | T1053.005 | `execution` | `phase3/persistence/5119_scheduled_task_script.yml` | `execution/5119_scheduled_task_script.yml` | migrated |
| 5120 | T1053.005 | `execution` | `phase3/persistence/5120_scheduled_task_user_path.yml` | `execution/5120_scheduled_task_user_path.yml` | migrated |
| 5121 | T1543.003 | `persistence` | `phase3/persistence/5121_service_user_writable_image.yml` | `persistence/5121_service_user_writable_image.yml` | migrated |
| 5122 | T1053.003 | `execution` | `phase3/persistence/5122_linux_cron_path_change.yml` | `execution/5122_linux_cron_path_change.yml` | migrated |
| 5123 | T1543.002 | `persistence` | `phase3/persistence/5123_linux_systemd_unit_change.yml` | `persistence/5123_linux_systemd_unit_change.yml` | migrated |
| 5124 | T1548.003 | `defense_evasion` | `phase3/privilege_escalation/5124_linux_sudo_interactive_root.yml` | `defense_evasion/5124_linux_sudo_interactive_root.yml` | migrated |
| 5125 | T1562.001 | `defense_evasion` | `phase3/defense_evasion/5125_powershell_disable_defender.yml` | `defense_evasion/5125_powershell_disable_defender.yml` | migrated |
| 5126 | T1562.001 | `defense_evasion` | `phase3/defense_evasion/5126_powershell_defender_exclusion.yml` | `defense_evasion/5126_powershell_defender_exclusion.yml` | migrated |
| 5127 | T1562.001 | `defense_evasion` | `phase3/defense_evasion/5127_powershell_audit_policy_change.yml` | `defense_evasion/5127_powershell_audit_policy_change.yml` | migrated |
| 5128 | T1562.012 | `defense_evasion` | `phase3/defense_evasion/5128_linux_disable_audit.yml` | `defense_evasion/5128_linux_disable_audit.yml` | migrated |
| 5129 | T1003.002 | `credential_access` | `phase3/credential_access/5129_save_sam_hive.yml` | `credential_access/5129_save_sam_hive.yml` | migrated |
| 5130 | T1003.003 | `credential_access` | `phase3/credential_access/5130_ntdsutil_ifm.yml` | `credential_access/5130_ntdsutil_ifm.yml` | migrated |
| 5131 | T1555.004 | `credential_access` | `phase3/credential_access/5131_credential_manager_enumeration.yml` | `credential_access/5131_credential_manager_enumeration.yml` | migrated |
| 5132 | T1003.008 | `credential_access` | `phase3/credential_access/5132_linux_shadow_access.yml` | `credential_access/5132_linux_shadow_access.yml` | migrated |
| 5133 | T1552.004 | `credential_access` | `phase3/credential_access/5133_linux_ssh_private_key_access.yml` | `credential_access/5133_linux_ssh_private_key_access.yml` | migrated |
| 5134 | T1569.002 | `execution` | `phase3/lateral_movement/5134_psexec_service_execution.yml` | `execution/5134_psexec_service_execution.yml` | migrated |
| 5135 | T1021.006 | `lateral_movement` | `phase3/lateral_movement/5135_winrm_provider_process.yml` | `lateral_movement/5135_winrm_provider_process.yml` | migrated |
| 5136 | T1018 | `discovery` | `phase3/discovery/5136_nltest_domain_controller_discovery.yml` | `discovery/5136_nltest_domain_controller_discovery.yml` | migrated |
| 5137 | T1069.002 | `discovery` | `phase3/discovery/5137_domain_admin_group_discovery.yml` | `discovery/5137_domain_admin_group_discovery.yml` | migrated |
| 5138 | T1547.001 | `persistence` | `phase3/persistence/5138_registry_run_key.yml` | `persistence/5138_registry_run_key.yml` | migrated |
| 5139 | T1562.001 | `defense_evasion` | `phase3/impact/5139_taskkill_security_process.yml` | `defense_evasion/5139_taskkill_security_process.yml` | migrated |
| 5140 | T1490 | `impact` | `phase3/impact/5140_vssadmin_delete_shadows.yml` | `impact/5140_vssadmin_delete_shadows.yml` | migrated |
| 5141 | T1046 | `discovery` | `phase3/discovery/5141_nmap_network_discovery.yml` | `discovery/5141_nmap_network_discovery.yml` | migrated |
| 5142 | T1003.004 | `credential_access` | `phase3/credential_access/5142_lsa_secrets_hive_export.yml` | `credential_access/5142_lsa_secrets_hive_export.yml` | migrated |
| 5143 | T1003.005 | `credential_access` | `phase3/credential_access/5143_cached_domain_credentials_hive_export.yml` | `credential_access/5143_cached_domain_credentials_hive_export.yml` | migrated |
| 5144 | T1003.006 | `credential_access` | `phase3/credential_access/5144_dcsync_replication_rights.yml` | `credential_access/5144_dcsync_replication_rights.yml` | migrated |
| 5145 | T1003.007 | `credential_access` | `phase3/credential_access/5145_linux_procfs_memory_access.yml` | `credential_access/5145_linux_procfs_memory_access.yml` | migrated |
| 5146 | T1040 | `credential_access` | `phase3/credential_access/5146_network_capture_utility.yml` | `credential_access/5146_network_capture_utility.yml` | migrated |
| 5147 | T1110.002 | `credential_access` | `phase3/credential_access/5147_password_cracking_tool.yml` | `credential_access/5147_password_cracking_tool.yml` | migrated |
| 5148 | T1110.003 | `credential_access` | `phase3/credential_access/5148_windows_password_spray.yml` | `credential_access/5148_windows_password_spray.yml` | migrated |
| 5149 | T1552.001 | `credential_access` | `phase3/credential_access/5149_sensitive_credential_file_created.yml` | `credential_access/5149_sensitive_credential_file_created.yml` | migrated |
| 5150 | T1552.002 | `credential_access` | `phase3/credential_access/5150_registry_default_password_access.yml` | `credential_access/5150_registry_default_password_access.yml` | migrated |
| 5151 | T1112 | `defense_evasion` | `phase3/credential_access/5151_wdigest_use_logon_credential.yml` | `defense_evasion/5151_wdigest_use_logon_credential.yml` | migrated |
| 5152 | T1556.002 | `credential_access` | `phase3/credential_access/5152_password_filter_dll_registration.yml` | `credential_access/5152_password_filter_dll_registration.yml` | migrated |
| 5153 | T1558.001 | `credential_access` | `phase3/credential_access/5153_golden_ticket_tool_command.yml` | `credential_access/5153_golden_ticket_tool_command.yml` | migrated |
| 5154 | T1558.002 | `credential_access` | `phase3/credential_access/5154_silver_ticket_tool_command.yml` | `credential_access/5154_silver_ticket_tool_command.yml` | migrated |
| 5155 | T1187 | `credential_access` | `phase3/credential_access/5155_forced_authentication_smb.yml` | `credential_access/5155_forced_authentication_smb.yml` | migrated |
| 5156 | T1649 | `credential_access` | `phase3/credential_access/5156_certificate_private_key_export.yml` | `credential_access/5156_certificate_private_key_export.yml` | migrated |
| 5157 | T1552.006 | `credential_access` | `phase3/credential_access/5157_gpp_cpassword_search.yml` | `credential_access/5157_gpp_cpassword_search.yml` | migrated |
| 5158 | T1555.003 | `credential_access` | `phase3/credential_access/5158_browser_credential_database_access.yml` | `credential_access/5158_browser_credential_database_access.yml` | migrated |
| 5159 | T1555.005 | `credential_access` | `phase3/credential_access/5159_password_manager_vault_archive.yml` | `credential_access/5159_password_manager_vault_archive.yml` | migrated |
| 5160 | T1556.001 | `credential_access` | `phase3/credential_access/5160_authentication_package_registry_change.yml` | `credential_access/5160_authentication_package_registry_change.yml` | migrated |
| 5161 | T1556.008 | `credential_access` | `phase3/credential_access/5161_network_provider_dll_registry_change.yml` | `credential_access/5161_network_provider_dll_registry_change.yml` | migrated |
| 5162 | T1037.001 | `persistence` | `phase3/persistence/5162_logon_script_registry_value.yml` | `persistence/5162_logon_script_registry_value.yml` | migrated |
| 5163 | T1037.003 | `persistence` | `phase3/persistence/5163_sysvol_logon_script_created.yml` | `persistence/5163_sysvol_logon_script_created.yml` | migrated |
| 5164 | T1053.002 | `execution` | `phase3/persistence/5164_at_job_process_creation.yml` | `execution/5164_at_job_process_creation.yml` | migrated |
| 5165 | T1547.004 | `persistence` | `phase3/persistence/5165_winlogon_notify_registry_value.yml` | `persistence/5165_winlogon_notify_registry_value.yml` | migrated |
| 5166 | T1547.009 | `persistence` | `phase3/persistence/5166_startup_shortcut_created.yml` | `persistence/5166_startup_shortcut_created.yml` | migrated |
| 5167 | T1547.014 | `persistence` | `phase3/persistence/5167_active_setup_stubpath_changed.yml` | `persistence/5167_active_setup_stubpath_changed.yml` | migrated |
| 5168 | T1546.010 | `persistence` | `phase3/persistence/5168_appinit_dlls_registry_value.yml` | `persistence/5168_appinit_dlls_registry_value.yml` | migrated |
| 5169 | T1546.015 | `persistence` | `phase3/persistence/5169_com_hijack_registry_value.yml` | `persistence/5169_com_hijack_registry_value.yml` | migrated |
| 5170 | T1562.002 | `defense_evasion` | `phase3/defense_evasion/5170_audit_policy_change.yml` | `defense_evasion/5170_audit_policy_change.yml` | migrated |
| 5171 | T1070.004 | `defense_evasion` | `phase3/defense_evasion/5171_evtx_file_deletion.yml` | `defense_evasion/5171_evtx_file_deletion.yml` | migrated |
| 5172 | T1021.002 | `lateral_movement` | `phase3/lateral_movement/5172_smb_admin_share_access.yml` | `lateral_movement/5172_smb_admin_share_access.yml` | migrated |
| 5173 | T1218.003 | `defense_evasion` | `phase3/execution/5173_cmstp_silent_inf_execution.yml` | `defense_evasion/5173_cmstp_silent_inf_execution.yml` | migrated |
| 5203 | T1071.004 | `command_and_control` | `reconnaissance/5203_dns_query_burst.yml` | `command_and_control/5203_dns_query_burst.yml` | merged |
| 5211 | T1046 | `discovery` | `reconnaissance/5211_wfp_blocked_port_scan.yml` | `discovery/5211_wfp_blocked_port_scan.yml` | merged |
| 5212 | T1046 | `discovery` | `reconnaissance/5212_suricata_network_scan_alert.yml` | `discovery/5212_suricata_network_scan_alert.yml` | merged |
| 5601 | T1082 | `discovery` | `phase3/discovery/5601_system_information_discovery.yml` | `discovery/5601_system_information_discovery.yml` | migrated |
| 5602 | T1083 | `discovery` | `phase3/discovery/5602_file_and_directory_discovery.yml` | `discovery/5602_file_and_directory_discovery.yml` | migrated |
| 5603 | T1016 | `discovery` | `phase3/discovery/5603_network_configuration_discovery.yml` | `discovery/5603_network_configuration_discovery.yml` | migrated |
| 5604 | T1033 | `discovery` | `phase3/discovery/5604_system_owner_user_discovery.yml` | `discovery/5604_system_owner_user_discovery.yml` | migrated |
| 5605 | T1049 | `discovery` | `phase3/discovery/5605_network_connections_discovery.yml` | `discovery/5605_network_connections_discovery.yml` | migrated |
| 5606 | T1057 | `discovery` | `phase3/discovery/5606_process_discovery_qprocess.yml` | `discovery/5606_process_discovery_qprocess.yml` | migrated |
| 5607 | T1069.001 | `discovery` | `phase3/discovery/5607_local_group_discovery_net1.yml` | `discovery/5607_local_group_discovery_net1.yml` | migrated |
| 5608 | T1087.001 | `discovery` | `phase3/discovery/5608_local_account_discovery_net1.yml` | `discovery/5608_local_account_discovery_net1.yml` | migrated |
| 5609 | T1087.002 | `discovery` | `phase3/discovery/5609_domain_account_discovery_net1.yml` | `discovery/5609_domain_account_discovery_net1.yml` | migrated |
| 5611 | T1562.004 | `defense_evasion` | `phase3/defense_evasion/5611_disable_windows_firewall_netsh.yml` | `defense_evasion/5611_disable_windows_firewall_netsh.yml` | migrated |
| 5612 | T1070.004 | `defense_evasion` | `phase3/defense_evasion/5612_indicator_removal_usn_journal_delete.yml` | `defense_evasion/5612_indicator_removal_usn_journal_delete.yml` | migrated |
| 5613 | T1003.004 | `credential_access` | `phase3/credential_access/5613_lsa_secrets_registry_dump.yml` | `credential_access/5613_lsa_secrets_registry_dump.yml` | migrated |
| 5614 | T1003.005 | `credential_access` | `phase3/credential_access/5614_cached_domain_credentials_dump.yml` | `credential_access/5614_cached_domain_credentials_dump.yml` | migrated |
| 5615 | T1552.002 | `credential_access` | `phase3/credential_access/5615_credentials_in_registry_search.yml` | `credential_access/5615_credentials_in_registry_search.yml` | migrated |
| 5616 | T1555.003 | `credential_access` | `phase3/credential_access/5616_credentials_from_web_browsers_script.yml` | `credential_access/5616_credentials_from_web_browsers_script.yml` | migrated |
| 5617 | T1550.002 | `defense_evasion` | `phase3/lateral_movement/5617_pass_the_hash_commandline.yml` | `defense_evasion/5617_pass_the_hash_commandline.yml` | migrated |
| 5618 | T1550.003 | `defense_evasion` | `phase3/lateral_movement/5618_pass_the_ticket_injection.yml` | `defense_evasion/5618_pass_the_ticket_injection.yml` | migrated |
| 5619 | T1021.002 | `lateral_movement` | `phase3/lateral_movement/5619_smb_windows_admin_shares_mount.yml` | `lateral_movement/5619_smb_windows_admin_shares_mount.yml` | migrated |
| 5620 | T1546.008 | `persistence` | `phase3/persistence/5620_accessibility_features_ifeo_backdoor.yml` | `persistence/5620_accessibility_features_ifeo_backdoor.yml` | migrated |
| 5621 | T1546.012 | `persistence` | `phase3/persistence/5621_ifeo_debugger_persistence.yml` | `persistence/5621_ifeo_debugger_persistence.yml` | migrated |
| 5622 | T1547.004 | `persistence` | `phase3/persistence/5622_winlogon_helper_dll_persistence.yml` | `persistence/5622_winlogon_helper_dll_persistence.yml` | migrated |
| 5623 | T1546.015 | `persistence` | `phase3/persistence/5623_com_hijacking_inprocserver32.yml` | `persistence/5623_com_hijacking_inprocserver32.yml` | migrated |
| 5624 | T1140 | `defense_evasion` | `phase3/defense_evasion/5624_deobfuscate_decode_certutil.yml` | `defense_evasion/5624_deobfuscate_decode_certutil.yml` | migrated |
| 5625 | T1218.001 | `defense_evasion` | `phase3/defense_evasion/5625_compiled_html_file_hh_execution.yml` | `defense_evasion/5625_compiled_html_file_hh_execution.yml` | migrated |
| 5626 | T1218.003 | `defense_evasion` | `phase3/defense_evasion/5626_cmstp_silent_inf_execution.yml` | `defense_evasion/5626_cmstp_silent_inf_execution.yml` | migrated |
| 5627 | T1218.009 | `defense_evasion` | `phase3/defense_evasion/5627_regsvcs_regasm_proxy_execution.yml` | `defense_evasion/5627_regsvcs_regasm_proxy_execution.yml` | migrated |
| 5628 | T1220 | `defense_evasion` | `phase3/defense_evasion/5628_xsl_script_processing_wmic.yml` | `defense_evasion/5628_xsl_script_processing_wmic.yml` | migrated |
| 5629 | T1090.001 | `command_and_control` | `phase3/command_and_control/5629_internal_proxy_netsh_portproxy.yml` | `command_and_control/5629_internal_proxy_netsh_portproxy.yml` | migrated |
| 5630 | T1485 | `impact` | `phase3/impact/5630_data_destruction_cipher_sdelete.yml` | `impact/5630_data_destruction_cipher_sdelete.yml` | migrated |
| 5633 | T1048.003 | `exfiltration` | `phase3/exfiltration/5633_exfiltration_unencrypted_non_c2_curl_ftp.yml` | `exfiltration/5633_exfiltration_unencrypted_non_c2_curl_ftp.yml` | migrated |
| 5634 | T1567.002 | `exfiltration` | `phase3/exfiltration/5634_exfiltration_cloud_storage_rclone_azcopy.yml` | `exfiltration/5634_exfiltration_cloud_storage_rclone_azcopy.yml` | migrated |
| 5635 | T1041 | `exfiltration` | `phase3/exfiltration/5635_exfiltration_over_c2_powershell_post.yml` | `exfiltration/5635_exfiltration_over_c2_powershell_post.yml` | migrated |
| 5636 | T1020 | `exfiltration` | `phase3/exfiltration/5636_automated_exfiltration_scp_pscp.yml` | `exfiltration/5636_automated_exfiltration_scp_pscp.yml` | migrated |
| 5637 | T1190 | `initial_access` | `phase3/initial_access/5637_exploit_public_facing_app_webshell_spawn.yml` | `initial_access/5637_exploit_public_facing_app_webshell_spawn.yml` | migrated |
| 5638 | T1566.001 | `initial_access` | `phase3/initial_access/5638_spearphishing_attachment_high_risk_extension.yml` | `initial_access/5638_spearphishing_attachment_high_risk_extension.yml` | migrated |
| 5639 | T1566.002 | `initial_access` | `phase3/initial_access/5639_spearphishing_link_outlook_payload_launch.yml` | `initial_access/5639_spearphishing_link_outlook_payload_launch.yml` | migrated |
| 5640 | T1133 | `initial_access` | `phase3/initial_access/5640_external_remote_services_rdp_logon.yml` | `initial_access/5640_external_remote_services_rdp_logon.yml` | migrated |
| 5641 | T1059.005 | `execution` | `phase3/execution/5641_visual_basic_wscript_cscript_temp.yml` | `execution/5641_visual_basic_wscript_cscript_temp.yml` | migrated |
| 5642 | T1053.002 | `execution` | `phase3/execution/5642_scheduled_task_at_execution.yml` | `execution/5642_scheduled_task_at_execution.yml` | migrated |
| 5643 | T1204.001 | `execution` | `phase3/execution/5643_malicious_link_webdav_execution.yml` | `execution/5643_malicious_link_webdav_execution.yml` | migrated |
| 5644 | T1059.006 | `execution` | `phase3/execution/5644_python_inline_reverse_shell_execution.yml` | `execution/5644_python_inline_reverse_shell_execution.yml` | migrated |
| 5645 | T1053.006 | `execution` | `phase3/execution/5645_linux_systemd_timer_execution.yml` | `execution/5645_linux_systemd_timer_execution.yml` | migrated |
| 5646 | T1129 | `execution` | `phase3/execution/5646_shared_modules_unc_dll_load.yml` | `execution/5646_shared_modules_unc_dll_load.yml` | migrated |
| 5647 | T1547.009 | `persistence` | `phase3/persistence/5647_shortcut_modification_startup_lnk.yml` | `persistence/5647_shortcut_modification_startup_lnk.yml` | migrated |
| 5648 | T1547.014 | `persistence` | `phase3/persistence/5648_active_setup_stubpath_persistence.yml` | `persistence/5648_active_setup_stubpath_persistence.yml` | migrated |
| 5649 | T1546.007 | `persistence` | `phase3/persistence/5649_netsh_helper_dll_persistence.yml` | `persistence/5649_netsh_helper_dll_persistence.yml` | migrated |
| 5650 | T1546.010 | `persistence` | `phase3/persistence/5650_appinit_dlls_registry_persistence.yml` | `persistence/5650_appinit_dlls_registry_persistence.yml` | migrated |
| 5651 | T1546.011 | `persistence` | `phase3/persistence/5651_application_shimming_sdbinst.yml` | `persistence/5651_application_shimming_sdbinst.yml` | migrated |
| 5652 | T1134.001 | `defense_evasion` | `phase3/privilege_escalation/5652_token_impersonation_theft_potato.yml` | `defense_evasion/5652_token_impersonation_theft_potato.yml` | migrated |
| 5653 | T1055.001 | `defense_evasion` | `phase3/privilege_escalation/5653_dll_injection_mavinject.yml` | `defense_evasion/5653_dll_injection_mavinject.yml` | migrated |
| 5654 | T1547.006 | `persistence` | `phase3/persistence/5654_linux_kernel_module_insmod_tmp.yml` | `persistence/5654_linux_kernel_module_insmod_tmp.yml` | migrated |
| 5655 | T1070.003 | `defense_evasion` | `phase3/defense_evasion/5655_clear_powershell_command_history.yml` | `defense_evasion/5655_clear_powershell_command_history.yml` | migrated |
| 5656 | T1070.006 | `defense_evasion` | `phase3/defense_evasion/5656_timestomp_powershell_file_timestamps.yml` | `defense_evasion/5656_timestomp_powershell_file_timestamps.yml` | migrated |
| 5657 | T1564.001 | `defense_evasion` | `phase3/defense_evasion/5657_hidden_files_attrib_system_hidden.yml` | `defense_evasion/5657_hidden_files_attrib_system_hidden.yml` | migrated |
| 5658 | T1564.002 | `defense_evasion` | `phase3/defense_evasion/5658_hidden_users_specialaccounts_userlist.yml` | `defense_evasion/5658_hidden_users_specialaccounts_userlist.yml` | migrated |
| 5659 | T1564.003 | `defense_evasion` | `phase3/defense_evasion/5659_hidden_window_wscript_batch_mode.yml` | `defense_evasion/5659_hidden_window_wscript_batch_mode.yml` | migrated |
| 5660 | T1564.004 | `defense_evasion` | `phase3/defense_evasion/5660_ntfs_alternate_data_stream_powershell.yml` | `defense_evasion/5660_ntfs_alternate_data_stream_powershell.yml` | migrated |
| 5661 | T1218.008 | `defense_evasion` | `phase3/defense_evasion/5661_odbcconf_regsvr_proxy_execution.yml` | `defense_evasion/5661_odbcconf_regsvr_proxy_execution.yml` | migrated |
| 5662 | T1553.004 | `defense_evasion` | `phase3/defense_evasion/5662_install_root_certificate_certutil.yml` | `defense_evasion/5662_install_root_certificate_certutil.yml` | migrated |
| 5663 | T1552.003 | `credential_access` | `phase3/credential_access/5663_linux_bash_history_credential_search.yml` | `credential_access/5663_linux_bash_history_credential_search.yml` | migrated |
| 5664 | T1552.006 | `credential_access` | `phase3/credential_access/5664_gpp_cpassword_sysvol_discovery.yml` | `credential_access/5664_gpp_cpassword_sysvol_discovery.yml` | migrated |
| 5665 | T1558.001 | `credential_access` | `phase3/credential_access/5665_kerberos_golden_ticket_forgery.yml` | `credential_access/5665_kerberos_golden_ticket_forgery.yml` | migrated |
| 5666 | T1558.002 | `credential_access` | `phase3/credential_access/5666_kerberos_silver_ticket_forgery.yml` | `credential_access/5666_kerberos_silver_ticket_forgery.yml` | migrated |
| 5667 | T1570 | `lateral_movement` | `phase3/lateral_movement/5667_lateral_tool_transfer_admin_share_copy.yml` | `lateral_movement/5667_lateral_tool_transfer_admin_share_copy.yml` | migrated |
| 5668 | T1482 | `discovery` | `phase3/discovery/5668_domain_trust_discovery_nltest.yml` | `discovery/5668_domain_trust_discovery_nltest.yml` | migrated |
| 5669 | T1518.001 | `discovery` | `phase3/discovery/5669_security_software_discovery_wmi_av.yml` | `discovery/5669_security_software_discovery_wmi_av.yml` | migrated |
| 5670 | T1572 | `command_and_control` | `phase3/command_and_control/5670_protocol_tunneling_plink_chisel_ssh.yml` | `command_and_control/5670_protocol_tunneling_plink_chisel_ssh.yml` | migrated |
| 5671 | T1490 | `impact` | `phase3/impact/5671_inhibit_system_recovery_vss_bcdedit.yml` | `impact/5671_inhibit_system_recovery_vss_bcdedit.yml` | migrated |
| 5672 | T1563.002 | `lateral_movement` | `phase3/lateral_movement/5672_rdp_session_hijacking_tscon.yml` | `lateral_movement/5672_rdp_session_hijacking_tscon.yml` | migrated |
| 5673 | T1003.006 | `credential_access` | `phase3/credential_access/5673_dcsync_replication_execution.yml` | `credential_access/5673_dcsync_replication_execution.yml` | migrated |
| 5674 | T1037.001 | `persistence` | `phase3/persistence/5674_userinitmprlogonscript_registry_persistence.yml` | `persistence/5674_userinitmprlogonscript_registry_persistence.yml` | migrated |
| 5675 | T1027.004 | `defense_evasion` | `phase3/defense_evasion/5675_compile_after_delivery_csc_vbc.yml` | `defense_evasion/5675_compile_after_delivery_csc_vbc.yml` | migrated |
| 5676 | T1003.007 | `credential_access` | `phase3/credential_access/5676_linux_proc_filesystem_memory_dump.yml` | `credential_access/5676_linux_proc_filesystem_memory_dump.yml` | migrated |
| 5677 | T1040 | `credential_access` | `phase3/credential_access/5677_network_sniffing_packet_capture.yml` | `credential_access/5677_network_sniffing_packet_capture.yml` | migrated |
| 5678 | T1098.004 | `persistence` | `phase3/persistence/5678_linux_ssh_authorized_keys_modification.yml` | `persistence/5678_linux_ssh_authorized_keys_modification.yml` | migrated |
| 5679 | T1055.008 | `defense_evasion` | `phase3/privilege_escalation/5679_linux_ptrace_process_injection.yml` | `defense_evasion/5679_linux_ptrace_process_injection.yml` | migrated |
| 5680 | T1187 | `credential_access` | `phase3/credential_access/5680_forced_authentication_ntlm_coercion.yml` | `credential_access/5680_forced_authentication_ntlm_coercion.yml` | migrated |
| 5681 | T1201 | `discovery` | `phase3/discovery/5681_password_policy_discovery_net_accounts.yml` | `discovery/5681_password_policy_discovery_net_accounts.yml` | migrated |
| 5682 | T1562.002 | `defense_evasion` | `phase3/defense_evasion/5682_disable_windows_event_logging.yml` | `defense_evasion/5682_disable_windows_event_logging.yml` | migrated |
| 5683 | T1546.009 | `persistence` | `phase3/persistence/5683_appcert_dlls_registry_persistence.yml` | `persistence/5683_appcert_dlls_registry_persistence.yml` | migrated |
| 5684 | T1547.005 | `persistence` | `phase3/persistence/5684_lsa_security_packages_persistence.yml` | `persistence/5684_lsa_security_packages_persistence.yml` | migrated |
| 5685 | T1547.002 | `persistence` | `phase3/persistence/5685_lsa_authentication_packages_persistence.yml` | `persistence/5685_lsa_authentication_packages_persistence.yml` | migrated |
| 5686 | T1547.010 | `persistence` | `phase3/persistence/5686_print_port_monitors_persistence.yml` | `persistence/5686_print_port_monitors_persistence.yml` | migrated |
| 5687 | T1547.012 | `persistence` | `phase3/persistence/5687_print_processors_persistence.yml` | `persistence/5687_print_processors_persistence.yml` | migrated |
| 5688 | T1546.002 | `persistence` | `phase3/persistence/5688_screensaver_registry_persistence.yml` | `persistence/5688_screensaver_registry_persistence.yml` | migrated |
| 5689 | T1546.001 | `persistence` | `phase3/persistence/5689_file_association_hijack_assoc_ftype.yml` | `persistence/5689_file_association_hijack_assoc_ftype.yml` | migrated |
| 5690 | T1546.013 | `persistence` | `phase3/persistence/5690_powershell_profile_modification.yml` | `persistence/5690_powershell_profile_modification.yml` | migrated |
| 5691 | T1136.002 | `persistence` | `phase3/persistence/5691_domain_account_creation.yml` | `persistence/5691_domain_account_creation.yml` | migrated |
| 5692 | T1505.003 | `persistence` | `phase3/persistence/5692_webshell_webserver_spawning_shell.yml` | `persistence/5692_webshell_webserver_spawning_shell.yml` | migrated |
| 5693 | T1021.003 | `lateral_movement` | `phase3/lateral_movement/5693_dcom_lateral_movement_process_spawn.yml` | `lateral_movement/5693_dcom_lateral_movement_process_spawn.yml` | migrated |
| 5694 | T1546.004 | `persistence` | `phase3/persistence/5694_linux_shell_profile_modification.yml` | `persistence/5694_linux_shell_profile_modification.yml` | migrated |
| 5695 | T1059.001 | `execution` | `phase3/execution/5695_powershell_win32_api_amsi_bypass.yml` | `execution/5695_powershell_win32_api_amsi_bypass.yml` | migrated |
| 5696 | T1059.001 | `execution` | `phase3/execution/5696_sysmon7_unmanaged_powershell_load.yml` | `execution/5696_sysmon7_unmanaged_powershell_load.yml` | migrated |
| 5697 | T1055 | `defense_evasion` | `phase3/defense_evasion/5697_sysmon8_cross_process_thread_injection.yml` | `defense_evasion/5697_sysmon8_cross_process_thread_injection.yml` | migrated |
| 5698 | T1055 | `defense_evasion` | `phase3/defense_evasion/5698_sysmon10_sensitive_process_access.yml` | `defense_evasion/5698_sysmon10_sensitive_process_access.yml` | migrated |
| 5699 | T1547.008 | `persistence` | `phase3/persistence/5699_lsass_non_system32_dll_load.yml` | `persistence/5699_lsass_non_system32_dll_load.yml` | migrated |
| 5700 | T1547.003 | `persistence` | `phase3/persistence/5700_w32time_time_provider_persistence.yml` | `persistence/5700_w32time_time_provider_persistence.yml` | migrated |
| 5701 | T1505.005 | `persistence` | `phase3/persistence/5701_terminal_services_dll_persistence.yml` | `persistence/5701_terminal_services_dll_persistence.yml` | migrated |
| 5702 | T1556.002 | `credential_access` | `phase3/credential_access/5702_lsa_password_filter_notification_packages.yml` | `credential_access/5702_lsa_password_filter_notification_packages.yml` | migrated |
| 5703 | T1574.012 | `defense_evasion` | `phase3/defense_evasion/5703_cor_profiler_registry_hijack.yml` | `defense_evasion/5703_cor_profiler_registry_hijack.yml` | migrated |
| 5704 | T1553.003 | `defense_evasion` | `phase3/defense_evasion/5704_sip_trust_provider_hijack.yml` | `defense_evasion/5704_sip_trust_provider_hijack.yml` | migrated |
| 5705 | T1137.002 | `persistence` | `phase3/persistence/5705_office_test_registry_persistence.yml` | `persistence/5705_office_test_registry_persistence.yml` | migrated |
| 5706 | T1137.004 | `persistence` | `phase3/persistence/5706_outlook_home_page_persistence.yml` | `persistence/5706_outlook_home_page_persistence.yml` | migrated |
| 5707 | T1218.013 | `defense_evasion` | `phase3/defense_evasion/5707_mavinject_dll_injection.yml` | `defense_evasion/5707_mavinject_dll_injection.yml` | migrated |
| 5708 | T1562.009 | `defense_evasion` | `phase3/defense_evasion/5708_bcdedit_safe_mode_boot.yml` | `defense_evasion/5708_bcdedit_safe_mode_boot.yml` | migrated |
| 5709 | T1562.003 | `defense_evasion` | `phase3/defense_evasion/5709_impair_command_history_logging.yml` | `defense_evasion/5709_impair_command_history_logging.yml` | migrated |
| 5710 | T1563.001 | `lateral_movement` | `phase3/lateral_movement/5710_linux_ssh_agent_hijacking.yml` | `lateral_movement/5710_linux_ssh_agent_hijacking.yml` | migrated |
| 5711 | T1557.001 | `collection` | `phase3/collection/5711_llmnr_nbtns_poisoning_inveigh_responder.yml` | `collection/5711_llmnr_nbtns_poisoning_inveigh_responder.yml` | migrated |
| 5712 | T1558.004 | `credential_access` | `phase3/credential_access/5712_asrep_roasting_tooling.yml` | `credential_access/5712_asrep_roasting_tooling.yml` | migrated |
| 5713 | T1112 | `defense_evasion` | `phase3/defense_evasion/5713_suspicious_reg_modify_parent_or_path.yml` | `defense_evasion/5713_suspicious_reg_modify_parent_or_path.yml` | migrated |
| 5714 | T1053 | `execution` | `phase3/execution/5714_suspicious_schtasks_parent_or_path.yml` | `execution/5714_suspicious_schtasks_parent_or_path.yml` | migrated |
| 5715 | T1021 | `lateral_movement` | `phase3/lateral_movement/5715_scripted_remote_services_mstsc_winrs.yml` | `lateral_movement/5715_scripted_remote_services_mstsc_winrs.yml` | migrated |
| 5716 | T1548 | `defense_evasion` | `phase3/defense_evasion/5716_uac_bypass_registry_or_lolbin.yml` | `defense_evasion/5716_uac_bypass_registry_or_lolbin.yml` | migrated |
| 5717 | T1574.001 | `defense_evasion` | `phase3/defense_evasion/5717_sysmon7_system32_dll_search_order_hijack.yml` | `defense_evasion/5717_sysmon7_system32_dll_search_order_hijack.yml` | migrated |
| 5718 | T1003.001 | `credential_access` | `phase3/credential_access/5718_powershell_lsass_minidump.yml` | `credential_access/5718_powershell_lsass_minidump.yml` | migrated |
| 5719 | T1490 | `impact` | `phase3/impact/5719_powershell_shadowcopy_deletion.yml` | `impact/5719_powershell_shadowcopy_deletion.yml` | migrated |
| 5720 | T1562.002 | `defense_evasion` | `phase3/defense_evasion/5720_powershell_disable_event_logging.yml` | `defense_evasion/5720_powershell_disable_event_logging.yml` | migrated |
| 5721 | T1003.006 | `credential_access` | `phase3/credential_access/5721_powershell_dcsync_scriptblock.yml` | `credential_access/5721_powershell_dcsync_scriptblock.yml` | migrated |
| 5722 | T1021.003 | `lateral_movement` | `phase3/lateral_movement/5722_powershell_dcom_lateral_movement.yml` | `lateral_movement/5722_powershell_dcom_lateral_movement.yml` | migrated |
| 5723 | T1047 | `execution` | `phase3/execution/5723_wmi_multichannel_wmiprvse_or_ps.yml` | `execution/5723_wmi_multichannel_wmiprvse_or_ps.yml` | migrated |
| 5724 | T1105 | `command_and_control` | `phase3/command_and_control/5724_ingress_tool_transfer_ps_or_fim.yml` | `command_and_control/5724_ingress_tool_transfer_ps_or_fim.yml` | migrated |
| 5725 | T1543.003 | `persistence` | `phase3/persistence/5725_service_imagepath_suspicious_registry.yml` | `persistence/5725_service_imagepath_suspicious_registry.yml` | migrated |
| 5726 | T1053.005 | `execution` | `phase3/persistence/5726_scheduled_task_ps_or_xml_drop.yml` | `execution/5726_scheduled_task_ps_or_xml_drop.yml` | migrated |
| 5727 | T1218.011 | `defense_evasion` | `phase3/defense_evasion/5727_rundll32_untrusted_path_or_ordinal.yml` | `defense_evasion/5727_rundll32_untrusted_path_or_ordinal.yml` | migrated |
| 5728 | T1059.005 | `execution` | `phase3/execution/5728_wsh_vbscript_office_or_untrusted_path.yml` | `execution/5728_wsh_vbscript_office_or_untrusted_path.yml` | migrated |
| 5729 | T1059.007 | `execution` | `phase3/execution/5729_jscript_mshta_wsh_execution.yml` | `execution/5729_jscript_mshta_wsh_execution.yml` | migrated |
| 5730 | T1059.003 | `execution` | `phase3/execution/5730_suspicious_cmd_high_risk_parent.yml` | `execution/5730_suspicious_cmd_high_risk_parent.yml` | migrated |
| 5731 | T1562.010 | `defense_evasion` | `phase3/defense_evasion/5731_powershell_downgrade_v2_attack.yml` | `defense_evasion/5731_powershell_downgrade_v2_attack.yml` | migrated |
| 5732 | T1649 | `credential_access` | `phase3/credential_access/5732_adcs_certificate_theft_tooling.yml` | `credential_access/5732_adcs_certificate_theft_tooling.yml` | migrated |
| 5733 | T1218.002 | `defense_evasion` | `phase3/defense_evasion/5733_control_panel_cpl_untrusted_path.yml` | `defense_evasion/5733_control_panel_cpl_untrusted_path.yml` | migrated |
| 5734 | T1218.014 | `defense_evasion` | `phase3/defense_evasion/5734_mmc_untrusted_msc_execution.yml` | `defense_evasion/5734_mmc_untrusted_msc_execution.yml` | migrated |
| 5735 | T1137.001 | `persistence` | `phase3/persistence/5735_office_template_macro_drop.yml` | `persistence/5735_office_template_macro_drop.yml` | migrated |
| 5736 | T1137.006 | `persistence` | `phase3/persistence/5736_office_addin_persistence.yml` | `persistence/5736_office_addin_persistence.yml` | migrated |
| 5737 | T1505.004 | `persistence` | `phase3/persistence/5737_iis_module_component_persistence.yml` | `persistence/5737_iis_module_component_persistence.yml` | migrated |
| 5738 | T1037.003 | `persistence` | `phase3/persistence/5738_network_logon_script_ad_modification.yml` | `persistence/5738_network_logon_script_ad_modification.yml` | migrated |
| 5739 | T1070.005 | `defense_evasion` | `phase3/defense_evasion/5739_network_share_connection_removal.yml` | `defense_evasion/5739_network_share_connection_removal.yml` | migrated |
| 5740 | T1574.006 | `defense_evasion` | `phase3/defense_evasion/5740_linux_ld_preload_hijack.yml` | `defense_evasion/5740_linux_ld_preload_hijack.yml` | migrated |
| 5741 | T1070.002 | `defense_evasion` | `phase3/defense_evasion/5741_linux_clear_system_logs.yml` | `defense_evasion/5741_linux_clear_system_logs.yml` | migrated |
| 5742 | T1611 | `privilege_escalation` | `phase3/privilege_escalation/5742_linux_container_escape_to_host.yml` | `privilege_escalation/5742_linux_container_escape_to_host.yml` | migrated |
| 5743 | T1556.003 | `credential_access` | `phase3/credential_access/5743_linux_pam_module_tampering.yml` | `credential_access/5743_linux_pam_module_tampering.yml` | migrated |
| 5744 | T1547.013 | `persistence` | `phase3/persistence/5744_linux_xdg_autostart_persistence.yml` | `persistence/5744_linux_xdg_autostart_persistence.yml` | migrated |
| 5745 | T1037.004 | `persistence` | `phase3/persistence/5745_linux_rc_scripts_persistence.yml` | `persistence/5745_linux_rc_scripts_persistence.yml` | migrated |
| 5746 | T1546.005 | `persistence` | `phase3/persistence/5746_linux_trap_persistence.yml` | `persistence/5746_linux_trap_persistence.yml` | migrated |
| 5747 | T1134.005 | `defense_evasion` | `phase3/defense_evasion/5747_sid_history_injection.yml` | `defense_evasion/5747_sid_history_injection.yml` | migrated |
| 5748 | T1505.001 | `persistence` | `phase3/persistence/5748_sql_stored_procedure_xp_cmdshell.yml` | `persistence/5748_sql_stored_procedure_xp_cmdshell.yml` | migrated |
| 5749 | T1553.006 | `defense_evasion` | `phase3/defense_evasion/5749_code_signing_policy_modification.yml` | `defense_evasion/5749_code_signing_policy_modification.yml` | migrated |
| 5750 | T1574.009 | `defense_evasion` | `phase3/defense_evasion/5750_unquoted_service_path_hijack.yml` | `defense_evasion/5750_unquoted_service_path_hijack.yml` | migrated |
| 5751 | T1006 | `defense_evasion` | `phase3/defense_evasion/5751_direct_volume_access.yml` | `defense_evasion/5751_direct_volume_access.yml` | migrated |
| 5752 | T1553.005 | `defense_evasion` | `phase3/defense_evasion/5752_motw_zone_identifier_bypass.yml` | `defense_evasion/5752_motw_zone_identifier_bypass.yml` | migrated |
| 5753 | T1202 | `defense_evasion` | `phase3/defense_evasion/5753_indirect_command_execution_lolbin.yml` | `defense_evasion/5753_indirect_command_execution_lolbin.yml` | migrated |
| 5754 | T1127 | `defense_evasion` | `phase3/defense_evasion/5754_trusted_developer_utilities_proxy_exec.yml` | `defense_evasion/5754_trusted_developer_utilities_proxy_exec.yml` | migrated |
| 5755 | T1574.011 | `defense_evasion` | `phase3/defense_evasion/5755_service_registry_hijack_imagepath.yml` | `defense_evasion/5755_service_registry_hijack_imagepath.yml` | migrated |
| 5756 | T1134.002 | `defense_evasion` | `phase3/defense_evasion/5756_create_process_with_token_abuse.yml` | `defense_evasion/5756_create_process_with_token_abuse.yml` | migrated |
| 5757 | T1556.001 | `credential_access` | `phase3/credential_access/5757_dc_lsass_skeleton_key_auth_package.yml` | `credential_access/5757_dc_lsass_skeleton_key_auth_package.yml` | migrated |
| 5758 | T1574 | `defense_evasion` | `phase3/defense_evasion/5758_hijack_execution_flow_parent_rollup.yml` | `defense_evasion/5758_hijack_execution_flow_parent_rollup.yml` | migrated |
| 5759 | T1037 | `persistence` | `phase3/persistence/5759_boot_logon_init_scripts_parent_rollup.yml` | `persistence/5759_boot_logon_init_scripts_parent_rollup.yml` | migrated |
| 5760 | T1136 | `persistence` | `phase3/persistence/5760_create_account_parent_rollup.yml` | `persistence/5760_create_account_parent_rollup.yml` | migrated |
| 5761 | T1137 | `persistence` | `phase3/persistence/5761_office_application_startup_parent_rollup.yml` | `persistence/5761_office_application_startup_parent_rollup.yml` | migrated |
| 5762 | T1505 | `persistence` | `phase3/persistence/5762_server_software_component_parent_rollup.yml` | `persistence/5762_server_software_component_parent_rollup.yml` | migrated |
| 5763 | T1543 | `persistence` | `phase3/persistence/5763_create_modify_system_process_parent_rollup.yml` | `persistence/5763_create_modify_system_process_parent_rollup.yml` | migrated |
| 5764 | T1546 | `persistence` | `phase3/persistence/5764_event_triggered_execution_parent_rollup.yml` | `persistence/5764_event_triggered_execution_parent_rollup.yml` | migrated |
| 5765 | T1547 | `persistence` | `phase3/persistence/5765_boot_logon_autostart_parent_rollup.yml` | `persistence/5765_boot_logon_autostart_parent_rollup.yml` | migrated |
| 5766 | T1564.010 | `defense_evasion` | `phase3/defense_evasion/5766_sysmon25_process_argument_tampering.yml` | `defense_evasion/5766_sysmon25_process_argument_tampering.yml` | migrated |
| 5767 | T1014 | `defense_evasion` | `phase3/defense_evasion/5767_sysmon6_untrusted_kernel_driver_load.yml` | `defense_evasion/5767_sysmon6_untrusted_kernel_driver_load.yml` | migrated |
| 5768 | T1574.013 | `defense_evasion` | `phase3/defense_evasion/5768_sysmon10_kernel_callback_table_gui_injection.yml` | `defense_evasion/5768_sysmon10_kernel_callback_table_gui_injection.yml` | migrated |
| 5769 | T1134.003 | `defense_evasion` | `phase3/defense_evasion/5769_make_and_impersonate_token_abuse.yml` | `defense_evasion/5769_make_and_impersonate_token_abuse.yml` | migrated |
| 5770 | T1560.002 | `collection` | `phase3/collection/5770_scripted_archive_staging_in_temp.yml` | `collection/5770_scripted_archive_staging_in_temp.yml` | migrated |
| 5771 | T1041 | `exfiltration` | `phase3/exfiltration/5771_script_outbound_exfiltration_connection.yml` | `exfiltration/5771_script_outbound_exfiltration_connection.yml` | migrated |
| 5772 | T1563 | `lateral_movement` | `phase3/lateral_movement/5772_remote_service_session_hijack_parent_rollup.yml` | `lateral_movement/5772_remote_service_session_hijack_parent_rollup.yml` | migrated |
| 5773 | T1562.006 | `defense_evasion` | `phase3/defense_evasion/5773_indicator_blocking_etw_audit_disable.yml` | `defense_evasion/5773_indicator_blocking_etw_audit_disable.yml` | migrated |
| 5774 | T1529 | `impact` | `phase3/impact/5774_suspicious_system_shutdown_reboot.yml` | `impact/5774_suspicious_system_shutdown_reboot.yml` | migrated |
| 5775 | T1070.009 | `defense_evasion` | `phase3/defense_evasion/5775_clear_persistence_artifacts.yml` | `defense_evasion/5775_clear_persistence_artifacts.yml` | migrated |
| 5776 | T1021.005 | `lateral_movement` | `phase3/lateral_movement/5776_vnc_execution_or_port_5900.yml` | `lateral_movement/5776_vnc_execution_or_port_5900.yml` | migrated |
| 5777 | T1564.006 | `defense_evasion` | `phase3/defense_evasion/5777_hidden_virtual_instance_execution.yml` | `defense_evasion/5777_hidden_virtual_instance_execution.yml` | migrated |
| 5778 | T1564.005 | `defense_evasion` | `phase3/defense_evasion/5778_hidden_filesystem_vhd_or_loopback.yml` | `defense_evasion/5778_hidden_filesystem_vhd_or_loopback.yml` | migrated |
| 5779 | T1574.007 | `defense_evasion` | `phase3/defense_evasion/5779_path_env_var_interception.yml` | `defense_evasion/5779_path_env_var_interception.yml` | migrated |
| 5780 | T1574.010 | `defense_evasion` | `phase3/defense_evasion/5780_service_binary_overwrite_untrusted.yml` | `defense_evasion/5780_service_binary_overwrite_untrusted.yml` | migrated |
| 5781 | T1574.008 | `defense_evasion` | `phase3/defense_evasion/5781_search_order_hijack_writable_dir.yml` | `defense_evasion/5781_search_order_hijack_writable_dir.yml` | migrated |
| 5782 | T1491.001 | `impact` | `phase3/impact/5782_internal_defacement_webroot_or_wallpaper.yml` | `impact/5782_internal_defacement_webroot_or_wallpaper.yml` | migrated |
| 5783 | T1491.002 | `impact` | `phase3/impact/5783_external_defacement_http_hash_mismatch.yml` | `impact/5783_external_defacement_http_hash_mismatch.yml` | migrated |
| 5784 | T1491 | `impact` | `phase3/impact/5784_defacement_parent_rollup.yml` | `impact/5784_defacement_parent_rollup.yml` | migrated |
| 5785 | T1070.008 | `defense_evasion` | `phase3/defense_evasion/5785_clear_mailbox_data_audit.yml` | `defense_evasion/5785_clear_mailbox_data_audit.yml` | migrated |
| 5786 | T1564.008 | `defense_evasion` | `phase3/defense_evasion/5786_email_hiding_inbox_rules.yml` | `defense_evasion/5786_email_hiding_inbox_rules.yml` | migrated |
| 5787 | T1137.003 | `persistence` | `phase3/persistence/5787_outlook_forms_persistence.yml` | `persistence/5787_outlook_forms_persistence.yml` | migrated |
| 5788 | T1137.005 | `persistence` | `phase3/persistence/5788_outlook_rules_persistence.yml` | `persistence/5788_outlook_rules_persistence.yml` | migrated |
| 5789 | T1505.002 | `persistence` | `phase3/persistence/5789_exchange_transport_agent_persistence.yml` | `persistence/5789_exchange_transport_agent_persistence.yml` | migrated |
| 5790 | T1134.004 | `defense_evasion` | `phase3/defense_evasion/5790_ppid_spoofing_etw_or_tool.yml` | `defense_evasion/5790_ppid_spoofing_etw_or_tool.yml` | migrated |
| 5791 | T1560.003 | `collection` | `phase3/collection/5791_custom_archive_staging_nonstandard_ext.yml` | `collection/5791_custom_archive_staging_nonstandard_ext.yml` | migrated |
| 5792 | T1556.008 | `credential_access` | `phase3/credential_access/5792_network_provider_dll_persistence.yml` | `credential_access/5792_network_provider_dll_persistence.yml` | migrated |
| 5793 | T1216.001 | `defense_evasion` | `phase3/defense_evasion/5793_pubprn_script_proxy_execution.yml` | `defense_evasion/5793_pubprn_script_proxy_execution.yml` | migrated |
| 5794 | T1218.012 | `defense_evasion` | `phase3/defense_evasion/5794_verclsid_com_proxy_execution.yml` | `defense_evasion/5794_verclsid_com_proxy_execution.yml` | migrated |
| 5795 | T1484.001 | `defense_evasion` | `phase3/defense_evasion/5795_gpo_abuse_sharpgpo_sysvol.yml` | `defense_evasion/5795_gpo_abuse_sharpgpo_sysvol.yml` | migrated |
| 5796 | T1574.002 | `defense_evasion` | `phase3/defense_evasion/5796_dll_sideloading_writable_dir.yml` | `defense_evasion/5796_dll_sideloading_writable_dir.yml` | migrated |
| 5797 | T1221 | `defense_evasion` | `phase3/defense_evasion/5797_office_template_injection_outbound.yml` | `defense_evasion/5797_office_template_injection_outbound.yml` | migrated |
| 5798 | T1003 | `credential_access` | `phase3/credential_access/5798_os_credential_dumping_parent_rollup.yml` | `credential_access/5798_os_credential_dumping_parent_rollup.yml` | migrated |
| 5799 | T1110 | `credential_access` | `phase3/credential_access/5799_brute_force_parent_rollup.yml` | `credential_access/5799_brute_force_parent_rollup.yml` | migrated |
| 5800 | T1558 | `credential_access` | `phase3/credential_access/5800_kerberos_tickets_parent_rollup.yml` | `credential_access/5800_kerberos_tickets_parent_rollup.yml` | migrated |
| 5801 | T1595 | `reconnaissance` | `phase3/reconnaissance/5801_active_scanning_parent_rollup.yml` | `reconnaissance/5801_active_scanning_parent_rollup.yml` | migrated |
| 5802 | T1070 | `defense_evasion` | `phase3/defense_evasion/5802_indicator_removal_parent_rollup.yml` | `defense_evasion/5802_indicator_removal_parent_rollup.yml` | migrated |
| 5803 | T1562 | `defense_evasion` | `phase3/defense_evasion/5803_impair_defenses_parent_rollup.yml` | `defense_evasion/5803_impair_defenses_parent_rollup.yml` | migrated |
| 5804 | T1564 | `defense_evasion` | `phase3/defense_evasion/5804_hide_artifacts_parent_rollup.yml` | `defense_evasion/5804_hide_artifacts_parent_rollup.yml` | migrated |
| 5805 | T1552 | `credential_access` | `phase3/credential_access/5805_unsecured_credentials_parent_rollup.yml` | `credential_access/5805_unsecured_credentials_parent_rollup.yml` | migrated |
| 5806 | T1553 | `defense_evasion` | `phase3/defense_evasion/5806_subvert_trust_controls_parent_rollup.yml` | `defense_evasion/5806_subvert_trust_controls_parent_rollup.yml` | migrated |
| 5807 | T1556 | `credential_access` | `phase3/credential_access/5807_modify_auth_process_parent_rollup.yml` | `credential_access/5807_modify_auth_process_parent_rollup.yml` | migrated |
| 5808 | T1550 | `defense_evasion` | `phase3/defense_evasion/5808_use_alternate_auth_material_parent_rollup.yml` | `defense_evasion/5808_use_alternate_auth_material_parent_rollup.yml` | migrated |
| 5809 | T1069 | `discovery` | `phase3/discovery/5809_permission_groups_discovery_parent_rollup.yml` | `discovery/5809_permission_groups_discovery_parent_rollup.yml` | migrated |
| 5810 | T1204 | `execution` | `phase3/execution/5810_user_execution_parent_rollup.yml` | `execution/5810_user_execution_parent_rollup.yml` | migrated |
| 5811 | T1566 | `initial_access` | `phase3/initial_access/5811_phishing_parent_rollup.yml` | `initial_access/5811_phishing_parent_rollup.yml` | migrated |
| 5812 | T1555 | `credential_access` | `phase3/credential_access/5812_credentials_from_password_stores_parent_rollup.yml` | `credential_access/5812_credentials_from_password_stores_parent_rollup.yml` | migrated |
| 5813 | T1216 | `defense_evasion` | `phase3/defense_evasion/5813_system_script_proxy_execution_parent_rollup.yml` | `defense_evasion/5813_system_script_proxy_execution_parent_rollup.yml` | migrated |
| 5814 | T1484 | `defense_evasion` | `phase3/defense_evasion/5814_domain_policy_modification_parent_rollup.yml` | `defense_evasion/5814_domain_policy_modification_parent_rollup.yml` | migrated |
| 5815 | T1569 | `execution` | `phase3/execution/5815_system_services_parent_rollup.yml` | `execution/5815_system_services_parent_rollup.yml` | migrated |
| 5816 | T1036.007 | `defense_evasion` | `phase3/defense_evasion/5816_double_file_extension_execution.yml` | `defense_evasion/5816_double_file_extension_execution.yml` | migrated |
| 5817 | T1055.012 | `defense_evasion` | `phase3/defense_evasion/5817_process_hollowing_sysmon25.yml` | `defense_evasion/5817_process_hollowing_sysmon25.yml` | migrated |
| 5818 | T1567.004 | `exfiltration` | `phase3/exfiltration/5818_exfiltration_over_webhook_dns_ps.yml` | `exfiltration/5818_exfiltration_over_webhook_dns_ps.yml` | migrated |
| 5819 | T1567.003 | `exfiltration` | `phase3/exfiltration/5819_exfiltration_text_storage_sites.yml` | `exfiltration/5819_exfiltration_text_storage_sites.yml` | migrated |
| 5820 | T1559.002 | `execution` | `phase3/execution/5820_office_dde_execution.yml` | `execution/5820_office_dde_execution.yml` | migrated |
| 5821 | T1484.002 | `defense_evasion` | `phase3/defense_evasion/5821_domain_trust_modification.yml` | `defense_evasion/5821_domain_trust_modification.yml` | migrated |
| 5822 | T1556.005 | `credential_access` | `phase3/credential_access/5822_reversible_encryption_enabled.yml` | `credential_access/5822_reversible_encryption_enabled.yml` | migrated |
| 5823 | T1036.003 | `defense_evasion` | `phase3/defense_evasion/5823_rename_copy_system_utilities.yml` | `defense_evasion/5823_rename_copy_system_utilities.yml` | migrated |
| 5824 | T1055.004 | `defense_evasion` | `phase3/defense_evasion/5824_apc_process_injection_sysmon10.yml` | `defense_evasion/5824_apc_process_injection_sysmon10.yml` | migrated |
| 5825 | T1222.001 | `defense_evasion` | `phase3/defense_evasion/5825_windows_file_permissions_icacls_takeown.yml` | `defense_evasion/5825_windows_file_permissions_icacls_takeown.yml` | migrated |
| 5826 | T1222.002 | `defense_evasion` | `phase3/defense_evasion/5826_linux_file_permissions_chmod_staging.yml` | `defense_evasion/5826_linux_file_permissions_chmod_staging.yml` | migrated |
| 5827 | T1070.007 | `defense_evasion` | `phase3/defense_evasion/5827_clear_network_connection_history.yml` | `defense_evasion/5827_clear_network_connection_history.yml` | migrated |
| 5828 | T1222 | `defense_evasion` | `phase3/defense_evasion/5828_file_permissions_mod_parent_rollup.yml` | `defense_evasion/5828_file_permissions_mod_parent_rollup.yml` | migrated |
| 5829 | T1567 | `exfiltration` | `phase3/exfiltration/5829_exfiltration_over_web_service_parent_rollup.yml` | `exfiltration/5829_exfiltration_over_web_service_parent_rollup.yml` | migrated |
| 5830 | T1036 | `defense_evasion` | `phase3/defense_evasion/5830_masquerading_parent_rollup.yml` | `defense_evasion/5830_masquerading_parent_rollup.yml` | migrated |
| 5831 | T1559 | `execution` | `phase3/execution/5831_ipc_parent_rollup.yml` | `execution/5831_ipc_parent_rollup.yml` | migrated |
| 5832 | T1036.002 | `defense_evasion` | `phase3/defense_evasion/5832_right_to_left_override_rlo.yml` | `defense_evasion/5832_right_to_left_override_rlo.yml` | migrated |
| 5833 | T1036.005 | `defense_evasion` | `phase3/defense_evasion/5833_masquerade_system_binary_location.yml` | `defense_evasion/5833_masquerade_system_binary_location.yml` | migrated |
| 5834 | T1055.013 | `defense_evasion` | `phase3/defense_evasion/5834_process_doppelganging_sysmon25.yml` | `defense_evasion/5834_process_doppelganging_sysmon25.yml` | migrated |
| 5835 | T1556.007 | `credential_access` | `phase3/credential_access/5835_hybrid_identity_adsync_access.yml` | `credential_access/5835_hybrid_identity_adsync_access.yml` | migrated |
| 5836 | T1557.002 | `collection` | `phase3/collection/5836_linux_arp_cache_poisoning_tools.yml` | `collection/5836_linux_arp_cache_poisoning_tools.yml` | migrated |
| 5837 | T1114.001 | `collection` | `phase3/collection/5837_local_email_ost_pst_collection.yml` | `collection/5837_local_email_ost_pst_collection.yml` | migrated |
| 5838 | T1036.004 | `defense_evasion` | `phase3/defense_evasion/5838_masquerade_task_or_service_name.yml` | `defense_evasion/5838_masquerade_task_or_service_name.yml` | migrated |
| 5839 | T1055.009 | `defense_evasion` | `phase3/defense_evasion/5839_linux_proc_mem_injection.yml` | `defense_evasion/5839_linux_proc_mem_injection.yml` | migrated |
| 5840 | T1027.010 | `defense_evasion` | `phase3/defense_evasion/5840_powershell_command_obfuscation.yml` | `defense_evasion/5840_powershell_command_obfuscation.yml` | migrated |
| 5841 | T1036.006 | `defense_evasion` | `phase3/defense_evasion/5841_linux_space_after_filename.yml` | `defense_evasion/5841_linux_space_after_filename.yml` | migrated |
| 5842 | T1557 | `collection` | `phase3/collection/5842_aitm_parent_rollup.yml` | `collection/5842_aitm_parent_rollup.yml` | migrated |
| 5843 | T1027 | `defense_evasion` | `phase3/defense_evasion/5843_obfuscated_files_parent_rollup.yml` | `defense_evasion/5843_obfuscated_files_parent_rollup.yml` | migrated |
| 5844 | T1518 | `discovery` | `phase3/discovery/5844_software_discovery_parent_rollup.yml` | `discovery/5844_software_discovery_parent_rollup.yml` | migrated |
| 5845 | T1090 | `command_and_control` | `phase3/command_and_control/5845_proxy_parent_rollup.yml` | `command_and_control/5845_proxy_parent_rollup.yml` | migrated |
| 5846 | T1071 | `command_and_control` | `phase3/command_and_control/5846_application_layer_protocol_parent_rollup.yml` | `command_and_control/5846_application_layer_protocol_parent_rollup.yml` | migrated |
| 5847 | T1048 | `exfiltration` | `phase3/exfiltration/5847_exfil_alternative_protocol_parent_rollup.yml` | `exfiltration/5847_exfil_alternative_protocol_parent_rollup.yml` | migrated |
| 5848 | T1559.001 | `execution` | `phase3/execution/5848_powershell_com_instantiation_abuse.yml` | `execution/5848_powershell_com_instantiation_abuse.yml` | migrated |
| 5849 | T1219 | `command_and_control` | `phase3/command_and_control/5849_unauthorized_rmm_writable_path.yml` | `command_and_control/5849_unauthorized_rmm_writable_path.yml` | migrated |
| 5850 | T1113 | `collection` | `phase3/collection/5850_powershell_screen_capture.yml` | `collection/5850_powershell_screen_capture.yml` | migrated |
| 5851 | T1217 | `discovery` | `phase3/discovery/5851_browser_info_discovery_cli.yml` | `discovery/5851_browser_info_discovery_cli.yml` | migrated |
| 5852 | T1115 | `collection` | `phase3/collection/5852_powershell_clipboard_harvesting.yml` | `collection/5852_powershell_clipboard_harvesting.yml` | migrated |
| 5853 | T1615 | `discovery` | `phase3/discovery/5853_group_policy_discovery.yml` | `discovery/5853_group_policy_discovery.yml` | migrated |
| 5854 | T1556.006 | `credential_access` | `phase3/credential_access/5854_idp_keycloak_mfa_tampering.yml` | `credential_access/5854_idp_keycloak_mfa_tampering.yml` | migrated |
| 5855 | T1098 | `persistence` | `phase3/persistence/5855_idp_keycloak_account_manipulation.yml` | `persistence/5855_idp_keycloak_account_manipulation.yml` | migrated |
| 5856 | T1114 | `collection` | `phase3/collection/5856_email_collection_parent_rollup.yml` | `collection/5856_email_collection_parent_rollup.yml` | migrated |
| 5857 | T1071.001 | `command_and_control` | `phase3/command_and_control/5857_ndr_web_protocol_c2_beacon.yml` | `command_and_control/5857_ndr_web_protocol_c2_beacon.yml` | migrated |
| 5858 | T1573.001 | `command_and_control` | `phase3/command_and_control/5858_ndr_encrypted_channel_ja3_cipher.yml` | `command_and_control/5858_ndr_encrypted_channel_ja3_cipher.yml` | migrated |
| 5859 | T1573.002 | `command_and_control` | `phase3/command_and_control/5859_ndr_self_signed_tls_c2.yml` | `command_and_control/5859_ndr_self_signed_tls_c2.yml` | migrated |
| 5860 | T1568.001 | `command_and_control` | `phase3/command_and_control/5860_ndr_fast_flux_dns.yml` | `command_and_control/5860_ndr_fast_flux_dns.yml` | migrated |
| 5861 | T1568.002 | `command_and_control` | `phase3/command_and_control/5861_ndr_dga_nxdomain_anomaly.yml` | `command_and_control/5861_ndr_dga_nxdomain_anomaly.yml` | migrated |
| 5862 | T1571 | `command_and_control` | `phase3/command_and_control/5862_ndr_non_standard_port_c2.yml` | `command_and_control/5862_ndr_non_standard_port_c2.yml` | migrated |
| 5863 | T1090.002 | `command_and_control` | `phase3/command_and_control/5863_ndr_external_proxy_tunnel.yml` | `command_and_control/5863_ndr_external_proxy_tunnel.yml` | migrated |
| 5864 | T1090.003 | `command_and_control` | `phase3/command_and_control/5864_ndr_tor_multihop_proxy.yml` | `command_and_control/5864_ndr_tor_multihop_proxy.yml` | migrated |
| 5865 | T1557.003 | `collection` | `phase3/collection/5865_ndr_dhcp_spoofing.yml` | `collection/5865_ndr_dhcp_spoofing.yml` | migrated |
| 5866 | T1048.002 | `exfiltration` | `phase3/exfiltration/5866_ndr_encrypted_exfil_sftp_ssh.yml` | `exfiltration/5866_ndr_encrypted_exfil_sftp_ssh.yml` | migrated |
| 5867 | T1056.001 | `collection` | `phase3/collection/5867_sysmon_keylogger_hook_injection.yml` | `collection/5867_sysmon_keylogger_hook_injection.yml` | migrated |
| 5868 | T1056.002 | `collection` | `phase3/collection/5868_gui_credential_prompt_spoofing.yml` | `collection/5868_gui_credential_prompt_spoofing.yml` | migrated |
| 5869 | T1056.003 | `collection` | `phase3/collection/5869_ndr_web_portal_credential_capture.yml` | `collection/5869_ndr_web_portal_credential_capture.yml` | migrated |
| 5870 | T1056.004 | `collection` | `phase3/collection/5870_sysmon_credential_api_hook_injection.yml` | `collection/5870_sysmon_credential_api_hook_injection.yml` | migrated |
| 5871 | T1539 | `credential_access` | `phase3/credential_access/5871_sysmon_browser_cookie_theft.yml` | `credential_access/5871_sysmon_browser_cookie_theft.yml` | migrated |
| 5872 | T1555.005 | `credential_access` | `phase3/credential_access/5872_sysmon_password_manager_vault_access.yml` | `credential_access/5872_sysmon_password_manager_vault_access.yml` | migrated |
| 5873 | T1016.002 | `discovery` | `phase3/discovery/5873_netsh_wlan_wifi_key_dump.yml` | `discovery/5873_netsh_wlan_wifi_key_dump.yml` | migrated |
| 5874 | T1016.001 | `discovery` | `phase3/discovery/5874_external_ip_connectivity_discovery.yml` | `discovery/5874_external_ip_connectivity_discovery.yml` | migrated |
| 5875 | T1012 | `discovery` | `phase3/discovery/5875_sensitive_registry_credential_query.yml` | `discovery/5875_sensitive_registry_credential_query.yml` | migrated |
| 5876 | T1176 | `persistence` | `phase3/persistence/5876_browser_extension_forcelist_persistence.yml` | `persistence/5876_browser_extension_forcelist_persistence.yml` | migrated |
| 5877 | T1210 | `lateral_movement` | `phase3/lateral_movement/5877_ndr_remote_service_exploitation.yml` | `lateral_movement/5877_ndr_remote_service_exploitation.yml` | migrated |
| 5878 | T1135 | `discovery` | `phase3/discovery/5878_network_share_discovery.yml` | `discovery/5878_network_share_discovery.yml` | migrated |
| 5879 | T1654 | `discovery` | `phase3/discovery/5879_event_log_enumeration.yml` | `discovery/5879_event_log_enumeration.yml` | migrated |
| 5880 | T1124 | `discovery` | `phase3/discovery/5880_system_time_discovery.yml` | `discovery/5880_system_time_discovery.yml` | migrated |
| 5881 | T1652 | `discovery` | `phase3/discovery/5881_device_driver_discovery.yml` | `discovery/5881_device_driver_discovery.yml` | migrated |
| 5882 | T1120 | `discovery` | `phase3/discovery/5882_peripheral_device_discovery.yml` | `discovery/5882_peripheral_device_discovery.yml` | migrated |
| 5883 | T1653 | `persistence` | `phase3/persistence/5883_powercfg_sleep_disable.yml` | `persistence/5883_powercfg_sleep_disable.yml` | migrated |
| 5884 | T1567.001 | `exfiltration` | `phase3/exfiltration/5884_exfiltration_to_code_repository.yml` | `exfiltration/5884_exfiltration_to_code_repository.yml` | migrated |
| 5885 | T1052.001 | `exfiltration` | `phase3/exfiltration/5885_exfiltration_over_usb_drive.yml` | `exfiltration/5885_exfiltration_over_usb_drive.yml` | migrated |
| 5886 | T1531 | `impact` | `phase3/impact/5886_account_access_removal.yml` | `impact/5886_account_access_removal.yml` | migrated |
| 5887 | T1561.001 | `impact` | `phase3/impact/5887_disk_content_wipe.yml` | `impact/5887_disk_content_wipe.yml` | migrated |
| 5888 | T1080 | `lateral_movement` | `phase3/lateral_movement/5888_taint_shared_content_unc_drop.yml` | `lateral_movement/5888_taint_shared_content_unc_drop.yml` | migrated |
| 5889 | T1498 | `impact` | `phase3/impact/5889_ndr_network_dos_flood.yml` | `impact/5889_ndr_network_dos_flood.yml` | migrated |
| 5890 | T1027.011 | `defense_evasion` | `phase3/defense_evasion/5890_fileless_storage_registry_wmi.yml` | `defense_evasion/5890_fileless_storage_registry_wmi.yml` | migrated |
| 5891 | T1007 | `discovery` | `phase3/discovery/5891_system_service_discovery.yml` | `discovery/5891_system_service_discovery.yml` | migrated |
| 5892 | T1119 | `collection` | `phase3/collection/5892_powershell_automated_collection.yml` | `collection/5892_powershell_automated_collection.yml` | migrated |
| 5893 | T1561.002 | `impact` | `phase3/impact/5893_disk_structure_wipe.yml` | `impact/5893_disk_structure_wipe.yml` | migrated |
| 5894 | T1027.006 | `defense_evasion` | `phase3/defense_evasion/5894_html_smuggling_browser_drop.yml` | `defense_evasion/5894_html_smuggling_browser_drop.yml` | migrated |
| 5895 | T1036.001 | `defense_evasion` | `phase3/defense_evasion/5895_invalid_code_signature_image_load.yml` | `defense_evasion/5895_invalid_code_signature_image_load.yml` | migrated |
| 5896 | T1620 | `defense_evasion` | `phase3/defense_evasion/5896_powershell_reflective_code_loading.yml` | `defense_evasion/5896_powershell_reflective_code_loading.yml` | migrated |
| 5897 | T1497.001 | `defense_evasion` | `phase3/defense_evasion/5897_vm_sandbox_system_checks.yml` | `defense_evasion/5897_vm_sandbox_system_checks.yml` | migrated |
| 5898 | T1078.001 | `defense_evasion` | `phase3/defense_evasion/5898_default_account_logon_activity.yml` | `defense_evasion/5898_default_account_logon_activity.yml` | migrated |
| 5899 | T1078.003 | `defense_evasion` | `phase3/defense_evasion/5899_local_account_remote_logon.yml` | `defense_evasion/5899_local_account_remote_logon.yml` | migrated |
| 5900 | T1614.001 | `discovery` | `phase3/discovery/5900_system_language_discovery.yml` | `discovery/5900_system_language_discovery.yml` | migrated |
| 5901 | T1574.005 | `defense_evasion` | `phase3/defense_evasion/5901_msiexec_user_writable_installer.yml` | `defense_evasion/5901_msiexec_user_writable_installer.yml` | migrated |
| 5902 | T1114.003 | `collection` | `phase3/collection/5902_m365_email_forwarding_rule.yml` | `collection/5902_m365_email_forwarding_rule.yml` | migrated |
| 5903 | T1114.002 | `collection` | `phase3/collection/5903_m365_remote_email_collection.yml` | `collection/5903_m365_remote_email_collection.yml` | migrated |
| 5904 | T1213.002 | `collection` | `phase3/collection/5904_m365_sharepoint_bulk_collection.yml` | `collection/5904_m365_sharepoint_bulk_collection.yml` | migrated |
| 5905 | T1098.002 | `persistence` | `phase3/persistence/5905_m365_mailbox_delegate_permissions.yml` | `persistence/5905_m365_mailbox_delegate_permissions.yml` | migrated |
| 5906 | T1098.005 | `persistence` | `phase3/persistence/5906_entra_rogue_device_registration.yml` | `persistence/5906_entra_rogue_device_registration.yml` | migrated |
| 5907 | T1534 | `lateral_movement` | `phase3/lateral_movement/5907_m365_internal_spearphishing.yml` | `lateral_movement/5907_m365_internal_spearphishing.yml` | migrated |
| 5908 | T1606.002 | `credential_access` | `phase3/credential_access/5908_entra_forged_saml_token.yml` | `credential_access/5908_entra_forged_saml_token.yml` | migrated |
| 5909 | T1102 | `command_and_control` | `phase3/command_and_control/5909_ndr_web_service_c2_webhook.yml` | `command_and_control/5909_ndr_web_service_c2_webhook.yml` | migrated |
| 5910 | T1071.002 | `command_and_control` | `phase3/command_and_control/5910_ndr_ftp_c2_transfer.yml` | `command_and_control/5910_ndr_ftp_c2_transfer.yml` | migrated |
| 5911 | T1071.003 | `command_and_control` | `phase3/command_and_control/5911_ndr_mail_protocol_c2.yml` | `command_and_control/5911_ndr_mail_protocol_c2.yml` | migrated |
| 5912 | T1095 | `command_and_control` | `phase3/command_and_control/5912_ndr_non_app_layer_icmp_c2.yml` | `command_and_control/5912_ndr_non_app_layer_icmp_c2.yml` | migrated |
| 5913 | T1090.004 | `command_and_control` | `phase3/command_and_control/5913_ndr_domain_fronting_sni_mismatch.yml` | `command_and_control/5913_ndr_domain_fronting_sni_mismatch.yml` | migrated |
| 5914 | T1621 | `credential_access` | `phase3/credential_access/5914_entra_mfa_fatigue_request_generation.yml` | `credential_access/5914_entra_mfa_fatigue_request_generation.yml` | migrated |
| 5915 | T1562.008 | `defense_evasion` | `phase3/defense_evasion/5915_aws_cloudtrail_log_tampering.yml` | `defense_evasion/5915_aws_cloudtrail_log_tampering.yml` | migrated |
| 5916 | T1530 | `collection` | `phase3/collection/5916_aws_s3_public_exposure_or_collection.yml` | `collection/5916_aws_s3_public_exposure_or_collection.yml` | migrated |
| 5917 | T1078.004 | `defense_evasion` | `phase3/defense_evasion/5917_aws_root_or_no_mfa_console_login.yml` | `defense_evasion/5917_aws_root_or_no_mfa_console_login.yml` | migrated |
| 5918 | T1537 | `exfiltration` | `phase3/exfiltration/5918_aws_cross_account_snapshot_or_s3_exfil.yml` | `exfiltration/5918_aws_cross_account_snapshot_or_s3_exfil.yml` | migrated |
| 5919 | T1562.007 | `defense_evasion` | `phase3/defense_evasion/5919_aws_security_group_open_ingress.yml` | `defense_evasion/5919_aws_security_group_open_ingress.yml` | migrated |
| 5920 | T1555.006 | `credential_access` | `phase3/credential_access/5920_aws_secrets_manager_enumeration.yml` | `credential_access/5920_aws_secrets_manager_enumeration.yml` | migrated |
| 5921 | T1552.005 | `credential_access` | `phase3/credential_access/5921_cloud_imds_metadata_credential_access.yml` | `credential_access/5921_cloud_imds_metadata_credential_access.yml` | migrated |
| 5922 | T1027.001 | `defense_evasion` | `phase3/defense_evasion/5922_yara_binary_padding_overlay.yml` | `defense_evasion/5922_yara_binary_padding_overlay.yml` | migrated |
| 5923 | T1027.002 | `defense_evasion` | `phase3/defense_evasion/5923_yara_software_packing_detected.yml` | `defense_evasion/5923_yara_software_packing_detected.yml` | migrated |
| 5924 | T1027.003 | `defense_evasion` | `phase3/defense_evasion/5924_yara_steganography_payload.yml` | `defense_evasion/5924_yara_steganography_payload.yml` | migrated |
| 5925 | T1027.008 | `defense_evasion` | `phase3/defense_evasion/5925_yara_stripped_reflective_pe.yml` | `defense_evasion/5925_yara_stripped_reflective_pe.yml` | migrated |
| 5926 | T1027.009 | `defense_evasion` | `phase3/defense_evasion/5926_yara_embedded_payload_detected.yml` | `defense_evasion/5926_yara_embedded_payload_detected.yml` | migrated |
| 5927 | T1123 | `collection` | `phase3/collection/5927_sysmon_microphone_audio_capture.yml` | `collection/5927_sysmon_microphone_audio_capture.yml` | migrated |
| 5928 | T1125 | `collection` | `phase3/collection/5928_sysmon_webcam_video_capture.yml` | `collection/5928_sysmon_webcam_video_capture.yml` | migrated |
| 5929 | T1495 | `impact` | `phase3/impact/5929_firmware_tpm_corruption_tampering.yml` | `impact/5929_firmware_tpm_corruption_tampering.yml` | migrated |
| 5930 | T1106 | `execution` | `phase3/execution/5930_etw_native_api_direct_invocation.yml` | `execution/5930_etw_native_api_direct_invocation.yml` | migrated |
| 5931 | T1068 | `privilege_escalation` | `phase3/privilege_escalation/5931_edr_kernel_priv_esc_exploitation.yml` | `privilege_escalation/5931_edr_kernel_priv_esc_exploitation.yml` | migrated |
| 5932 | T1203 | `execution` | `phase3/execution/5932_edr_client_execution_exploitation.yml` | `execution/5932_edr_client_execution_exploitation.yml` | migrated |
| 6001 | T1136.001 | `persistence` | `phase3/persistence/6001_linux_account_created.yml` | `persistence/6001_linux_account_created.yml` | migrated |
| 6002 | T1098 | `persistence` | `phase3/persistence/6002_linux_group_membership_changed.yml` | `persistence/6002_linux_group_membership_changed.yml` | migrated |
| 6003 | T1098 | `persistence` | `phase3/persistence/6003_linux_account_database_changed.yml` | `persistence/6003_linux_account_database_changed.yml` | migrated |
| 6004 | T1087 | `discovery` | `phase3/discovery/6004_linux_account_discovery.yml` | `discovery/6004_linux_account_discovery.yml` | migrated |
| 6005 | T1069.002 | `discovery` | `phase3/discovery/6005_linux_group_discovery.yml` | `discovery/6005_linux_group_discovery.yml` | migrated |
| 6006 | T1018 | `discovery` | `phase3/discovery/6006_linux_remote_system_discovery.yml` | `discovery/6006_linux_remote_system_discovery.yml` | migrated |
| 6007 | T1046 | `discovery` | `phase3/discovery/6007_linux_network_service_discovery.yml` | `discovery/6007_linux_network_service_discovery.yml` | migrated |
| 6008 | T1053.006 | `execution` | `phase3/persistence/6008_linux_scheduled_task.yml` | `execution/6008_linux_scheduled_task.yml` | migrated |
| 6009 | T1059.007 | `execution` | `phase3/execution/6009_linux_node_script_execution.yml` | `execution/6009_linux_node_script_execution.yml` | migrated |
| 6010 | T1204.002 | `execution` | `phase3/execution/6010_linux_temp_execution.yml` | `execution/6010_linux_temp_execution.yml` | migrated |
| 6011 | T1569.002 | `execution` | `phase3/execution/6011_linux_service_execution.yml` | `execution/6011_linux_service_execution.yml` | migrated |
| 6012 | T1489 | `impact` | `phase3/impact/6012_linux_service_stop.yml` | `impact/6012_linux_service_stop.yml` | migrated |
| 6013 | T1490 | `impact` | `phase3/impact/6013_linux_recovery_inhibition.yml` | `impact/6013_linux_recovery_inhibition.yml` | migrated |
| 6014 | T1547.013 | `persistence` | `phase3/persistence/6014_linux_startup_persistence.yml` | `persistence/6014_linux_startup_persistence.yml` | migrated |
| 6015 | T1059 | `execution` | `phase3/execution/6015_linux_shell_execution.yml` | `execution/6015_linux_shell_execution.yml` | migrated |
| 6016 | T1078 | `defense_evasion` | `phase3/initial_access/6016_linux_valid_account_login.yml` | `defense_evasion/6016_linux_valid_account_login.yml` | migrated |
| 6017 | T1059.001 | `execution` | `phase3/execution/6017_linux_powershell_execution.yml` | `execution/6017_linux_powershell_execution.yml` | migrated |
| 6018 | T1562.001 | `defense_evasion` | `phase3/defense_evasion/6018_linux_security_service_disabled.yml` | `defense_evasion/6018_linux_security_service_disabled.yml` | migrated |
| 6019 | T1558.003 | `credential_access` | `phase3/credential_access/6019_linux_kerberoasting_tool.yml` | `credential_access/6019_linux_kerberoasting_tool.yml` | migrated |
| 6020 | T1558.004 | `credential_access` | `phase3/credential_access/6020_linux_asrep_roasting_tool.yml` | `credential_access/6020_linux_asrep_roasting_tool.yml` | migrated |
| 6021 | T1003.007 | `credential_access` | `phase3/credential_access/6021_linux_procfs_memory_access.yml` | `credential_access/6021_linux_procfs_memory_access.yml` | migrated |
| 6022 | T1070.002 | `defense_evasion` | `phase3/defense_evasion/6022_linux_clear_logs.yml` | `defense_evasion/6022_linux_clear_logs.yml` | migrated |
| 6023 | T1555.005 | `credential_access` | `phase3/credential_access/6023_linux_password_manager_access.yml` | `credential_access/6023_linux_password_manager_access.yml` | migrated |

## Existing tactic tag conflicts

Existing `attack.<tactic>` tags that conflict with the chosen tactic: 2.

| Rule | Technique | Chosen tactic | Existing tactic tags |
| ---: | --- | --- | --- |
| 5211 | T1046 | `discovery` | attack.reconnaissance |
| 5212 | T1046 | `discovery` | attack.reconnaissance |

## Tactic tags added

| Rule | Added tag |
| ---: | --- |
| 1001 | `attack.credential_access` |
| 1002 | `attack.credential_access` |
| 1003 | `attack.lateral_movement` |
| 2002 | `attack.defense_evasion` |
| 4001 | `attack.execution` |
| 4002 | `attack.command_and_control` |
| 4003 | `attack.impact` |
| 4004 | `attack.defense_evasion` |
| 4101 | `attack.execution` |
| 4102 | `attack.execution` |
| 4202 | `attack.persistence` |
| 4301 | `attack.execution` |
| 4302 | `attack.defense_evasion` |
| 4303 | `attack.credential_access` |
| 4304 | `attack.persistence` |
| 4305 | `attack.execution` |
| 4306 | `attack.defense_evasion` |
| 5009 | `attack.credential_access` |
| 5101 | `attack.lateral_movement` |
| 5102 | `attack.credential_access` |
| 5103 | `attack.defense_evasion` |
| 5104 | `attack.defense_evasion` |
| 5105 | `attack.defense_evasion` |
| 5106 | `attack.persistence` |
| 5107 | `attack.credential_access` |
| 5108 | `attack.credential_access` |
| 5109 | `attack.execution` |
| 5110 | `attack.defense_evasion` |
| 5111 | `attack.defense_evasion` |
| 5112 | `attack.defense_evasion` |
| 5113 | `attack.defense_evasion` |
| 5114 | `attack.execution` |
| 5115 | `attack.defense_evasion` |
| 5116 | `attack.defense_evasion` |
| 5117 | `attack.defense_evasion` |
| 5118 | `attack.execution` |
| 5119 | `attack.execution` |
| 5120 | `attack.execution` |
| 5121 | `attack.persistence` |
| 5122 | `attack.execution` |
| 5123 | `attack.persistence` |
| 5124 | `attack.defense_evasion` |
| 5125 | `attack.defense_evasion` |
| 5126 | `attack.defense_evasion` |
| 5127 | `attack.defense_evasion` |
| 5128 | `attack.defense_evasion` |
| 5129 | `attack.credential_access` |
| 5130 | `attack.credential_access` |
| 5131 | `attack.credential_access` |
| 5132 | `attack.credential_access` |
| 5133 | `attack.credential_access` |
| 5134 | `attack.execution` |
| 5135 | `attack.lateral_movement` |
| 5136 | `attack.discovery` |
| 5137 | `attack.discovery` |
| 5138 | `attack.persistence` |
| 5139 | `attack.defense_evasion` |
| 5140 | `attack.impact` |
| 5141 | `attack.discovery` |
| 5142 | `attack.credential_access` |
| 5143 | `attack.credential_access` |
| 5144 | `attack.credential_access` |
| 5145 | `attack.credential_access` |
| 5146 | `attack.credential_access` |
| 5147 | `attack.credential_access` |
| 5148 | `attack.credential_access` |
| 5149 | `attack.credential_access` |
| 5150 | `attack.credential_access` |
| 5151 | `attack.defense_evasion` |
| 5152 | `attack.credential_access` |
| 5153 | `attack.credential_access` |
| 5154 | `attack.credential_access` |
| 5155 | `attack.credential_access` |
| 5156 | `attack.credential_access` |
| 5157 | `attack.credential_access` |
| 5158 | `attack.credential_access` |
| 5159 | `attack.credential_access` |
| 5160 | `attack.credential_access` |
| 5161 | `attack.credential_access` |
| 5162 | `attack.persistence` |
| 5163 | `attack.persistence` |
| 5164 | `attack.execution` |
| 5165 | `attack.persistence` |
| 5166 | `attack.persistence` |
| 5167 | `attack.persistence` |
| 5168 | `attack.persistence` |
| 5169 | `attack.persistence` |
| 5170 | `attack.defense_evasion` |
| 5171 | `attack.defense_evasion` |
| 5172 | `attack.lateral_movement` |
| 5173 | `attack.defense_evasion` |
| 5201 | `attack.reconnaissance` |
| 5202 | `attack.reconnaissance` |
| 5203 | `attack.command_and_control` |
| 5204 | `attack.reconnaissance` |
| 5205 | `attack.reconnaissance` |
| 5206 | `attack.reconnaissance` |
| 5207 | `attack.reconnaissance` |
| 5208 | `attack.reconnaissance` |
| 5209 | `attack.reconnaissance` |
| 5210 | `attack.reconnaissance` |
| 5211 | `attack.discovery` |
| 5212 | `attack.discovery` |
| 5301 | `attack.execution` |
| 5302 | `attack.execution` |
| 5501 | `attack.collection` |
| 5502 | `attack.collection` |
| 5503 | `attack.collection` |
| 5504 | `attack.collection` |
| 5505 | `attack.collection` |
| 5506 | `attack.collection` |
| 5507 | `attack.collection` |
| 5508 | `attack.collection` |
| 5509 | `attack.collection` |
| 5510 | `attack.collection` |
| 5601 | `attack.discovery` |
| 5602 | `attack.discovery` |
| 5603 | `attack.discovery` |
| 5604 | `attack.discovery` |
| 5605 | `attack.discovery` |
| 5606 | `attack.discovery` |
| 5607 | `attack.discovery` |
| 5608 | `attack.discovery` |
| 5609 | `attack.discovery` |
| 5610 | `attack.collection` |
| 5611 | `attack.defense_evasion` |
| 5612 | `attack.defense_evasion` |
| 5613 | `attack.credential_access` |
| 5614 | `attack.credential_access` |
| 5615 | `attack.credential_access` |
| 5616 | `attack.credential_access` |
| 5617 | `attack.defense_evasion` |
| 5618 | `attack.defense_evasion` |
| 5619 | `attack.lateral_movement` |
| 5620 | `attack.persistence` |
| 5621 | `attack.persistence` |
| 5622 | `attack.persistence` |
| 5623 | `attack.persistence` |
| 5624 | `attack.defense_evasion` |
| 5625 | `attack.defense_evasion` |
| 5626 | `attack.defense_evasion` |
| 5627 | `attack.defense_evasion` |
| 5628 | `attack.defense_evasion` |
| 5629 | `attack.command_and_control` |
| 5630 | `attack.impact` |
| 5631 | `attack.reconnaissance` |
| 5632 | `attack.reconnaissance` |
| 5633 | `attack.exfiltration` |
| 5634 | `attack.exfiltration` |
| 5635 | `attack.exfiltration` |
| 5636 | `attack.exfiltration` |
| 5637 | `attack.initial_access` |
| 5638 | `attack.initial_access` |
| 5639 | `attack.initial_access` |
| 5640 | `attack.initial_access` |
| 5641 | `attack.execution` |
| 5642 | `attack.execution` |
| 5643 | `attack.execution` |
| 5644 | `attack.execution` |
| 5645 | `attack.execution` |
| 5646 | `attack.execution` |
| 5647 | `attack.persistence` |
| 5648 | `attack.persistence` |
| 5649 | `attack.persistence` |
| 5650 | `attack.persistence` |
| 5651 | `attack.persistence` |
| 5652 | `attack.defense_evasion` |
| 5653 | `attack.defense_evasion` |
| 5654 | `attack.persistence` |
| 5655 | `attack.defense_evasion` |
| 5656 | `attack.defense_evasion` |
| 5657 | `attack.defense_evasion` |
| 5658 | `attack.defense_evasion` |
| 5659 | `attack.defense_evasion` |
| 5660 | `attack.defense_evasion` |
| 5661 | `attack.defense_evasion` |
| 5662 | `attack.defense_evasion` |
| 5663 | `attack.credential_access` |
| 5664 | `attack.credential_access` |
| 5665 | `attack.credential_access` |
| 5666 | `attack.credential_access` |
| 5667 | `attack.lateral_movement` |
| 5668 | `attack.discovery` |
| 5669 | `attack.discovery` |
| 5670 | `attack.command_and_control` |
| 5671 | `attack.impact` |
| 5672 | `attack.lateral_movement` |
| 5673 | `attack.credential_access` |
| 5674 | `attack.persistence` |
| 5675 | `attack.defense_evasion` |
| 5676 | `attack.credential_access` |
| 5677 | `attack.credential_access` |
| 5678 | `attack.persistence` |
| 5679 | `attack.defense_evasion` |
| 5680 | `attack.credential_access` |
| 5681 | `attack.discovery` |
| 5682 | `attack.defense_evasion` |
| 5683 | `attack.persistence` |
| 5684 | `attack.persistence` |
| 5685 | `attack.persistence` |
| 5686 | `attack.persistence` |
| 5687 | `attack.persistence` |
| 5688 | `attack.persistence` |
| 5689 | `attack.persistence` |
| 5690 | `attack.persistence` |
| 5691 | `attack.persistence` |
| 5692 | `attack.persistence` |
| 5693 | `attack.lateral_movement` |
| 5694 | `attack.persistence` |
| 5695 | `attack.execution` |
| 5696 | `attack.execution` |
| 5697 | `attack.defense_evasion` |
| 5698 | `attack.defense_evasion` |
| 5699 | `attack.persistence` |
| 5700 | `attack.persistence` |
| 5701 | `attack.persistence` |
| 5702 | `attack.credential_access` |
| 5703 | `attack.defense_evasion` |
| 5704 | `attack.defense_evasion` |
| 5705 | `attack.persistence` |
| 5706 | `attack.persistence` |
| 5707 | `attack.defense_evasion` |
| 5708 | `attack.defense_evasion` |
| 5709 | `attack.defense_evasion` |
| 5710 | `attack.lateral_movement` |
| 5711 | `attack.collection` |
| 5712 | `attack.credential_access` |
| 5713 | `attack.defense_evasion` |
| 5714 | `attack.execution` |
| 5715 | `attack.lateral_movement` |
| 5716 | `attack.defense_evasion` |
| 5717 | `attack.defense_evasion` |
| 5718 | `attack.credential_access` |
| 5719 | `attack.impact` |
| 5720 | `attack.defense_evasion` |
| 5721 | `attack.credential_access` |
| 5722 | `attack.lateral_movement` |
| 5723 | `attack.execution` |
| 5724 | `attack.command_and_control` |
| 5725 | `attack.persistence` |
| 5726 | `attack.execution` |
| 5727 | `attack.defense_evasion` |
| 5728 | `attack.execution` |
| 5729 | `attack.execution` |
| 5730 | `attack.execution` |
| 5731 | `attack.defense_evasion` |
| 5732 | `attack.credential_access` |
| 5733 | `attack.defense_evasion` |
| 5734 | `attack.defense_evasion` |
| 5735 | `attack.persistence` |
| 5736 | `attack.persistence` |
| 5737 | `attack.persistence` |
| 5738 | `attack.persistence` |
| 5739 | `attack.defense_evasion` |
| 5740 | `attack.defense_evasion` |
| 5741 | `attack.defense_evasion` |
| 5742 | `attack.privilege_escalation` |
| 5743 | `attack.credential_access` |
| 5744 | `attack.persistence` |
| 5745 | `attack.persistence` |
| 5746 | `attack.persistence` |
| 5747 | `attack.defense_evasion` |
| 5748 | `attack.persistence` |
| 5749 | `attack.defense_evasion` |
| 5750 | `attack.defense_evasion` |
| 5751 | `attack.defense_evasion` |
| 5752 | `attack.defense_evasion` |
| 5753 | `attack.defense_evasion` |
| 5754 | `attack.defense_evasion` |
| 5755 | `attack.defense_evasion` |
| 5756 | `attack.defense_evasion` |
| 5757 | `attack.credential_access` |
| 5758 | `attack.defense_evasion` |
| 5759 | `attack.persistence` |
| 5760 | `attack.persistence` |
| 5761 | `attack.persistence` |
| 5762 | `attack.persistence` |
| 5763 | `attack.persistence` |
| 5764 | `attack.persistence` |
| 5765 | `attack.persistence` |
| 5766 | `attack.defense_evasion` |
| 5767 | `attack.defense_evasion` |
| 5768 | `attack.defense_evasion` |
| 5769 | `attack.defense_evasion` |
| 5770 | `attack.collection` |
| 5771 | `attack.exfiltration` |
| 5772 | `attack.lateral_movement` |
| 5773 | `attack.defense_evasion` |
| 5774 | `attack.impact` |
| 5775 | `attack.defense_evasion` |
| 5776 | `attack.lateral_movement` |
| 5777 | `attack.defense_evasion` |
| 5778 | `attack.defense_evasion` |
| 5779 | `attack.defense_evasion` |
| 5780 | `attack.defense_evasion` |
| 5781 | `attack.defense_evasion` |
| 5782 | `attack.impact` |
| 5783 | `attack.impact` |
| 5784 | `attack.impact` |
| 5785 | `attack.defense_evasion` |
| 5786 | `attack.defense_evasion` |
| 5787 | `attack.persistence` |
| 5788 | `attack.persistence` |
| 5789 | `attack.persistence` |
| 5790 | `attack.defense_evasion` |
| 5791 | `attack.collection` |
| 5792 | `attack.credential_access` |
| 5793 | `attack.defense_evasion` |
| 5794 | `attack.defense_evasion` |
| 5795 | `attack.defense_evasion` |
| 5796 | `attack.defense_evasion` |
| 5797 | `attack.defense_evasion` |
| 5798 | `attack.credential_access` |
| 5799 | `attack.credential_access` |
| 5800 | `attack.credential_access` |
| 5801 | `attack.reconnaissance` |
| 5802 | `attack.defense_evasion` |
| 5803 | `attack.defense_evasion` |
| 5804 | `attack.defense_evasion` |
| 5805 | `attack.credential_access` |
| 5806 | `attack.defense_evasion` |
| 5807 | `attack.credential_access` |
| 5808 | `attack.defense_evasion` |
| 5809 | `attack.discovery` |
| 5810 | `attack.execution` |
| 5811 | `attack.initial_access` |
| 5812 | `attack.credential_access` |
| 5813 | `attack.defense_evasion` |
| 5814 | `attack.defense_evasion` |
| 5815 | `attack.execution` |
| 5816 | `attack.defense_evasion` |
| 5817 | `attack.defense_evasion` |
| 5818 | `attack.exfiltration` |
| 5819 | `attack.exfiltration` |
| 5820 | `attack.execution` |
| 5821 | `attack.defense_evasion` |
| 5822 | `attack.credential_access` |
| 5823 | `attack.defense_evasion` |
| 5824 | `attack.defense_evasion` |
| 5825 | `attack.defense_evasion` |
| 5826 | `attack.defense_evasion` |
| 5827 | `attack.defense_evasion` |
| 5828 | `attack.defense_evasion` |
| 5829 | `attack.exfiltration` |
| 5830 | `attack.defense_evasion` |
| 5831 | `attack.execution` |
| 5832 | `attack.defense_evasion` |
| 5833 | `attack.defense_evasion` |
| 5834 | `attack.defense_evasion` |
| 5835 | `attack.credential_access` |
| 5836 | `attack.collection` |
| 5837 | `attack.collection` |
| 5838 | `attack.defense_evasion` |
| 5839 | `attack.defense_evasion` |
| 5840 | `attack.defense_evasion` |
| 5841 | `attack.defense_evasion` |
| 5842 | `attack.collection` |
| 5843 | `attack.defense_evasion` |
| 5844 | `attack.discovery` |
| 5845 | `attack.command_and_control` |
| 5846 | `attack.command_and_control` |
| 5847 | `attack.exfiltration` |
| 5848 | `attack.execution` |
| 5849 | `attack.command_and_control` |
| 5850 | `attack.collection` |
| 5851 | `attack.discovery` |
| 5852 | `attack.collection` |
| 5853 | `attack.discovery` |
| 5854 | `attack.credential_access` |
| 5855 | `attack.persistence` |
| 5856 | `attack.collection` |
| 5857 | `attack.command_and_control` |
| 5858 | `attack.command_and_control` |
| 5859 | `attack.command_and_control` |
| 5860 | `attack.command_and_control` |
| 5861 | `attack.command_and_control` |
| 5862 | `attack.command_and_control` |
| 5863 | `attack.command_and_control` |
| 5864 | `attack.command_and_control` |
| 5865 | `attack.collection` |
| 5866 | `attack.exfiltration` |
| 5867 | `attack.collection` |
| 5868 | `attack.collection` |
| 5869 | `attack.collection` |
| 5870 | `attack.collection` |
| 5871 | `attack.credential_access` |
| 5872 | `attack.credential_access` |
| 5873 | `attack.discovery` |
| 5874 | `attack.discovery` |
| 5875 | `attack.discovery` |
| 5876 | `attack.persistence` |
| 5877 | `attack.lateral_movement` |
| 5878 | `attack.discovery` |
| 5879 | `attack.discovery` |
| 5880 | `attack.discovery` |
| 5881 | `attack.discovery` |
| 5882 | `attack.discovery` |
| 5883 | `attack.persistence` |
| 5884 | `attack.exfiltration` |
| 5885 | `attack.exfiltration` |
| 5886 | `attack.impact` |
| 5887 | `attack.impact` |
| 5888 | `attack.lateral_movement` |
| 5889 | `attack.impact` |
| 5890 | `attack.defense_evasion` |
| 5891 | `attack.discovery` |
| 5892 | `attack.collection` |
| 5893 | `attack.impact` |
| 5894 | `attack.defense_evasion` |
| 5895 | `attack.defense_evasion` |
| 5896 | `attack.defense_evasion` |
| 5897 | `attack.defense_evasion` |
| 5898 | `attack.defense_evasion` |
| 5899 | `attack.defense_evasion` |
| 5900 | `attack.discovery` |
| 5901 | `attack.defense_evasion` |
| 5902 | `attack.collection` |
| 5903 | `attack.collection` |
| 5904 | `attack.collection` |
| 5905 | `attack.persistence` |
| 5906 | `attack.persistence` |
| 5907 | `attack.lateral_movement` |
| 5908 | `attack.credential_access` |
| 5909 | `attack.command_and_control` |
| 5910 | `attack.command_and_control` |
| 5911 | `attack.command_and_control` |
| 5912 | `attack.command_and_control` |
| 5913 | `attack.command_and_control` |
| 5914 | `attack.credential_access` |
| 5915 | `attack.defense_evasion` |
| 5916 | `attack.collection` |
| 5917 | `attack.defense_evasion` |
| 5918 | `attack.exfiltration` |
| 5919 | `attack.defense_evasion` |
| 5920 | `attack.credential_access` |
| 5921 | `attack.credential_access` |
| 5922 | `attack.defense_evasion` |
| 5923 | `attack.defense_evasion` |
| 5924 | `attack.defense_evasion` |
| 5925 | `attack.defense_evasion` |
| 5926 | `attack.defense_evasion` |
| 5927 | `attack.collection` |
| 5928 | `attack.collection` |
| 5929 | `attack.impact` |
| 5930 | `attack.execution` |
| 5931 | `attack.privilege_escalation` |
| 5932 | `attack.execution` |
| 6001 | `attack.persistence` |
| 6002 | `attack.persistence` |
| 6003 | `attack.persistence` |
| 6004 | `attack.discovery` |
| 6005 | `attack.discovery` |
| 6006 | `attack.discovery` |
| 6007 | `attack.discovery` |
| 6008 | `attack.execution` |
| 6009 | `attack.execution` |
| 6010 | `attack.execution` |
| 6011 | `attack.execution` |
| 6012 | `attack.impact` |
| 6013 | `attack.impact` |
| 6014 | `attack.persistence` |
| 6015 | `attack.execution` |
| 6016 | `attack.defense_evasion` |
| 6017 | `attack.execution` |
| 6018 | `attack.defense_evasion` |
| 6019 | `attack.credential_access` |
| 6020 | `attack.credential_access` |
| 6021 | `attack.credential_access` |
| 6022 | `attack.defense_evasion` |
| 6023 | `attack.credential_access` |

## Multi-tactic techniques

Techniques with more than one ATT&CK tactic: 132.

| Rule | Technique | Chosen tactic | ATT&CK tactics |
| ---: | --- | --- | --- |
| 2002 | T1548.003 | `defense_evasion` | defense_evasion, privilege_escalation |
| 4004 | T1548.001 | `defense_evasion` | defense_evasion, privilege_escalation |
| 4202 | T1098 | `persistence` | persistence, privilege_escalation |
| 4304 | T1543.003 | `persistence` | persistence, privilege_escalation |
| 4305 | T1053.005 | `execution` | execution, persistence, privilege_escalation |
| 5103 | T1078 | `defense_evasion` | defense_evasion, initial_access, persistence, privilege_escalation |
| 5104 | T1078 | `defense_evasion` | defense_evasion, initial_access, persistence, privilege_escalation |
| 5105 | T1078 | `defense_evasion` | defense_evasion, initial_access, persistence, privilege_escalation |
| 5106 | T1098 | `persistence` | persistence, privilege_escalation |
| 5116 | T1197 | `defense_evasion` | defense_evasion, persistence |
| 5119 | T1053.005 | `execution` | execution, persistence, privilege_escalation |
| 5120 | T1053.005 | `execution` | execution, persistence, privilege_escalation |
| 5121 | T1543.003 | `persistence` | persistence, privilege_escalation |
| 5122 | T1053.003 | `execution` | execution, persistence, privilege_escalation |
| 5123 | T1543.002 | `persistence` | persistence, privilege_escalation |
| 5124 | T1548.003 | `defense_evasion` | defense_evasion, privilege_escalation |
| 5138 | T1547.001 | `persistence` | persistence, privilege_escalation |
| 5146 | T1040 | `credential_access` | credential_access, discovery |
| 5152 | T1556.002 | `credential_access` | credential_access, defense_evasion, persistence |
| 5160 | T1556.001 | `credential_access` | credential_access, defense_evasion, persistence |
| 5161 | T1556.008 | `credential_access` | credential_access, defense_evasion, persistence |
| 5162 | T1037.001 | `persistence` | persistence, privilege_escalation |
| 5163 | T1037.003 | `persistence` | persistence, privilege_escalation |
| 5164 | T1053.002 | `execution` | execution, persistence, privilege_escalation |
| 5165 | T1547.004 | `persistence` | persistence, privilege_escalation |
| 5166 | T1547.009 | `persistence` | persistence, privilege_escalation |
| 5167 | T1547.014 | `persistence` | persistence, privilege_escalation |
| 5168 | T1546.010 | `persistence` | persistence, privilege_escalation |
| 5169 | T1546.015 | `persistence` | persistence, privilege_escalation |
| 5504 | T1056 | `collection` | collection, credential_access |
| 5505 | T1056.001 | `collection` | collection, credential_access |
| 5506 | T1056.002 | `collection` | collection, credential_access |
| 5507 | T1056.003 | `collection` | collection, credential_access |
| 5508 | T1056.004 | `collection` | collection, credential_access |
| 5617 | T1550.002 | `defense_evasion` | defense_evasion, lateral_movement |
| 5618 | T1550.003 | `defense_evasion` | defense_evasion, lateral_movement |
| 5620 | T1546.008 | `persistence` | persistence, privilege_escalation |
| 5621 | T1546.012 | `persistence` | persistence, privilege_escalation |
| 5622 | T1547.004 | `persistence` | persistence, privilege_escalation |
| 5623 | T1546.015 | `persistence` | persistence, privilege_escalation |
| 5640 | T1133 | `initial_access` | initial_access, persistence |
| 5642 | T1053.002 | `execution` | execution, persistence, privilege_escalation |
| 5645 | T1053.006 | `execution` | execution, persistence, privilege_escalation |
| 5647 | T1547.009 | `persistence` | persistence, privilege_escalation |
| 5648 | T1547.014 | `persistence` | persistence, privilege_escalation |
| 5649 | T1546.007 | `persistence` | persistence, privilege_escalation |
| 5650 | T1546.010 | `persistence` | persistence, privilege_escalation |
| 5651 | T1546.011 | `persistence` | persistence, privilege_escalation |
| 5652 | T1134.001 | `defense_evasion` | defense_evasion, privilege_escalation |
| 5653 | T1055.001 | `defense_evasion` | defense_evasion, privilege_escalation |
| 5654 | T1547.006 | `persistence` | persistence, privilege_escalation |
| 5674 | T1037.001 | `persistence` | persistence, privilege_escalation |
| 5677 | T1040 | `credential_access` | credential_access, discovery |
| 5678 | T1098.004 | `persistence` | persistence, privilege_escalation |
| 5679 | T1055.008 | `defense_evasion` | defense_evasion, privilege_escalation |
| 5683 | T1546.009 | `persistence` | persistence, privilege_escalation |
| 5684 | T1547.005 | `persistence` | persistence, privilege_escalation |
| 5685 | T1547.002 | `persistence` | persistence, privilege_escalation |
| 5686 | T1547.010 | `persistence` | persistence, privilege_escalation |
| 5687 | T1547.012 | `persistence` | persistence, privilege_escalation |
| 5688 | T1546.002 | `persistence` | persistence, privilege_escalation |
| 5689 | T1546.001 | `persistence` | persistence, privilege_escalation |
| 5690 | T1546.013 | `persistence` | persistence, privilege_escalation |
| 5694 | T1546.004 | `persistence` | persistence, privilege_escalation |
| 5697 | T1055 | `defense_evasion` | defense_evasion, privilege_escalation |
| 5698 | T1055 | `defense_evasion` | defense_evasion, privilege_escalation |
| 5699 | T1547.008 | `persistence` | persistence, privilege_escalation |
| 5700 | T1547.003 | `persistence` | persistence, privilege_escalation |
| 5702 | T1556.002 | `credential_access` | credential_access, defense_evasion, persistence |
| 5703 | T1574.012 | `defense_evasion` | defense_evasion, persistence, privilege_escalation |
| 5711 | T1557.001 | `collection` | collection, credential_access |
| 5714 | T1053 | `execution` | execution, persistence, privilege_escalation |
| 5716 | T1548 | `defense_evasion` | defense_evasion, privilege_escalation |
| 5717 | T1574.001 | `defense_evasion` | defense_evasion, persistence, privilege_escalation |
| 5725 | T1543.003 | `persistence` | persistence, privilege_escalation |
| 5726 | T1053.005 | `execution` | execution, persistence, privilege_escalation |
| 5738 | T1037.003 | `persistence` | persistence, privilege_escalation |
| 5740 | T1574.006 | `defense_evasion` | defense_evasion, persistence, privilege_escalation |
| 5743 | T1556.003 | `credential_access` | credential_access, defense_evasion, persistence |
| 5744 | T1547.013 | `persistence` | persistence, privilege_escalation |
| 5745 | T1037.004 | `persistence` | persistence, privilege_escalation |
| 5746 | T1546.005 | `persistence` | persistence, privilege_escalation |
| 5747 | T1134.005 | `defense_evasion` | defense_evasion, privilege_escalation |
| 5750 | T1574.009 | `defense_evasion` | defense_evasion, persistence, privilege_escalation |
| 5755 | T1574.011 | `defense_evasion` | defense_evasion, persistence, privilege_escalation |
| 5756 | T1134.002 | `defense_evasion` | defense_evasion, privilege_escalation |
| 5757 | T1556.001 | `credential_access` | credential_access, defense_evasion, persistence |
| 5758 | T1574 | `defense_evasion` | defense_evasion, persistence, privilege_escalation |
| 5759 | T1037 | `persistence` | persistence, privilege_escalation |
| 5763 | T1543 | `persistence` | persistence, privilege_escalation |
| 5764 | T1546 | `persistence` | persistence, privilege_escalation |
| 5765 | T1547 | `persistence` | persistence, privilege_escalation |
| 5768 | T1574.013 | `defense_evasion` | defense_evasion, persistence, privilege_escalation |
| 5769 | T1134.003 | `defense_evasion` | defense_evasion, privilege_escalation |
| 5779 | T1574.007 | `defense_evasion` | defense_evasion, persistence, privilege_escalation |
| 5780 | T1574.010 | `defense_evasion` | defense_evasion, persistence, privilege_escalation |
| 5781 | T1574.008 | `defense_evasion` | defense_evasion, persistence, privilege_escalation |
| 5790 | T1134.004 | `defense_evasion` | defense_evasion, privilege_escalation |
| 5792 | T1556.008 | `credential_access` | credential_access, defense_evasion, persistence |
| 5795 | T1484.001 | `defense_evasion` | defense_evasion, privilege_escalation |
| 5796 | T1574.002 | `defense_evasion` | defense_evasion, persistence, privilege_escalation |
| 5807 | T1556 | `credential_access` | credential_access, defense_evasion, persistence |
| 5808 | T1550 | `defense_evasion` | defense_evasion, lateral_movement |
| 5814 | T1484 | `defense_evasion` | defense_evasion, privilege_escalation |
| 5817 | T1055.012 | `defense_evasion` | defense_evasion, privilege_escalation |
| 5821 | T1484.002 | `defense_evasion` | defense_evasion, privilege_escalation |
| 5822 | T1556.005 | `credential_access` | credential_access, defense_evasion, persistence |
| 5824 | T1055.004 | `defense_evasion` | defense_evasion, privilege_escalation |
| 5834 | T1055.013 | `defense_evasion` | defense_evasion, privilege_escalation |
| 5835 | T1556.007 | `credential_access` | credential_access, defense_evasion, persistence |
| 5836 | T1557.002 | `collection` | collection, credential_access |
| 5839 | T1055.009 | `defense_evasion` | defense_evasion, privilege_escalation |
| 5842 | T1557 | `collection` | collection, credential_access |
| 5854 | T1556.006 | `credential_access` | credential_access, defense_evasion, persistence |
| 5855 | T1098 | `persistence` | persistence, privilege_escalation |
| 5865 | T1557.003 | `collection` | collection, credential_access |
| 5867 | T1056.001 | `collection` | collection, credential_access |
| 5868 | T1056.002 | `collection` | collection, credential_access |
| 5869 | T1056.003 | `collection` | collection, credential_access |
| 5870 | T1056.004 | `collection` | collection, credential_access |
| 5897 | T1497.001 | `defense_evasion` | defense_evasion, discovery |
| 5898 | T1078.001 | `defense_evasion` | defense_evasion, initial_access, persistence, privilege_escalation |
| 5899 | T1078.003 | `defense_evasion` | defense_evasion, initial_access, persistence, privilege_escalation |
| 5901 | T1574.005 | `defense_evasion` | defense_evasion, persistence, privilege_escalation |
| 5905 | T1098.002 | `persistence` | persistence, privilege_escalation |
| 5906 | T1098.005 | `persistence` | persistence, privilege_escalation |
| 5917 | T1078.004 | `defense_evasion` | defense_evasion, initial_access, persistence, privilege_escalation |
| 6002 | T1098 | `persistence` | persistence, privilege_escalation |
| 6003 | T1098 | `persistence` | persistence, privilege_escalation |
| 6008 | T1053.006 | `execution` | execution, persistence, privilege_escalation |
| 6014 | T1547.013 | `persistence` | persistence, privilege_escalation |
| 6016 | T1078 | `defense_evasion` | defense_evasion, initial_access, persistence, privilege_escalation |

## Quarantined rules

| Rule | Title | Original path | Target path |
| ---: | --- | --- | --- |
| 2001 | sudo command executed | `linux_sudo_command.yml` | `_quarantine/2001_linux_sudo_command.yml` |
| 3002 | Critical system file changed | `linux_critical_system_file_changed.yml` | `_quarantine/3002_linux_critical_system_file_changed.yml` |

## Included untracked WIP rules

These files were untracked at migration start and were included by user decision.

| Rule | Original path | Target path | State |
| ---: | --- | --- | --- |
| 5211 | `reconnaissance/5211_wfp_blocked_port_scan.yml` | `discovery/5211_wfp_blocked_port_scan.yml` | merged |
| 5212 | `reconnaissance/5212_suricata_network_scan_alert.yml` | `discovery/5212_suricata_network_scan_alert.yml` | merged |
