# SigmaHQ rule attribution

The curated rule [windows_account_created.yml](sigma/persistence/4201_windows_account_created.yml)
is adapted from SigmaHQ's **Local User Creation** rule by Patrick Bareiss:

- Source: https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_user_creation.yml
- Original rule ID: `66b6be3d-55d0-4f47-9855-d69df21740ea`
- License: Detection Rule License 1.1 (DRL-1.1), https://github.com/SigmaHQ/Detection-Rule-License/blob/main/LICENSE.Detection.Rules.md
- Local changes: standardized MATEKK numeric rule ID, retained the Event ID 4720 behavior, added local schema and tuning metadata, scoped use to member servers, and aligned ATT&CK to T1136.001.

The author remains in the rule metadata and in generated alert evidence. The
upstream license requires retaining the author, source URI, license reference,
and author attribution on messages based on matches. Preserve those fields in
any export or downstream alert view.
