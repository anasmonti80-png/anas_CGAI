# CyberGuard AI — Cross-Agent Progress

## Handoff protocol

Read this file and `AI_CLOUD_HANDOFF.md` before modifying the project. Treat the Git commit history as authoritative when this file and the branch disagree. Update this file in the same commit as each completed checkpoint.

## Current checkpoint

- **CG-187 implementation:** Secure Boot, TPM, system disk encryption/protection, recovery counts only and no keys; escrow remains unverified. Review-only documented procedure, restore test, rollback, independent admin and no execution. Four focused tests passed; two local full runs 593 pass/1 Windows-only skip and 219/219 smoke; actual Windows/Chromium CI pending. Next CG-188; target CG-900; accepted prefix CG-180.

- **CG-186 implementation:** read-only Credential Guard and VBS configured/running evidence, hardware/Secure Boot/OS build/SKU/domain role, platform limits, no secrets and no settings change, bilingual UI. Three focused tests passed; two full local runs 589 pass/1 Windows-only skip, 218/218 smoke; all three OS CI 46611512654 and Chromium passed. Actual Windows VBS running, CG disabled/not running; expanded edition/license/VM UI recheck pending. target CG-900; accepted prefix CG-180.

- **CG-185 implementation:** Read-only Windows App Control posture and optional CiTool, bounded Code Integrity and MSI evidence, software review candidates, audit-first kernel/user pilot, compatibility/legacy/rollback and independent review, bilingual UI. Four focused local tests passed; two local runs 586 pass/1 Windows-only skip and 218/218 smoke; Actual CI 46610632847 all three OS and Chromium passed. Real Windows kernel enforced/user off, four policies, no audit/block events or vulnerable-driver prevention proof. No authorized positive pilot. Next CG-186; target CG-900; fully accepted prefix CG-180.

- **CG-184 implementation:** Cross-platform read-only tamper mode, bounded evidence, Windows 5013/5007 separated, macOS sample, Linux preview Audit only, reported attempts and hash-bound offline Advanced Hunting export, review-only alert, bilingual UI. Seven focused and two local full suites 582/582 passed, 216/216 smoke checks passed; actual CI 46609475811 all three platforms and Chromium passed. Real Windows tamper mode disabled; Linux/macOS Defender not installed. Authorized positive lab evidence absent. Next CG-185; target CG-900; fully accepted prefix CG-180.

- **CG-183 implementation:** CFA read-only mode, custom protected folders, allowed application inventory and bounded audit evidence; bilingual UI, independent admin review, Audit before Block, no execution, backup limitation. Three focused tests and local 575/575 passed twice; actual Windows and Ubuntu/Chromium CI 46607965104 green, CFA disabled/zero events; macOS queued. No enterprise pilot. Next independent implementation CG-184; target CG-900, accepted prefix CG-180.

- **CG-182 implementation:** ASR read-only rule modes, minimized exclusion names and bounded 7-day event collection, audit-first pilot proposal, business-impact gates, distinct second-admin review, no execution, and bilingual Sources UI. Four focused tests and local verify→requirements→verify 572/572 passed. Actual all three OS CI 46606761765 and Chromium passed. Real collected rule and event count zero; no authorized actual ASR pilot or write integration. Target CG-900. The current fully accepted prefix remains CG-180.

- **Phase target:** CG-900, following sequential implementation and separate evidence-gated acceptance; external lab blockers do not halt independent engineering. CG-181 added an opt-in hashed Entra device binding, offline MDE Machines export import and source-reported health projection. Eight CG-181 tests passed (synthetic fixtures and actual local CLI/ingest); local verify→requirements→verify passed 568/568; CI run 46604155213 passed Windows/macOS/Ubuntu and real Chromium. Windows actual MAPS off and SENSE stopped; portal unverified. Evidence artifacts/cg181-mde-import-ci-evidence.json. Live licensed MDE lab with unique Entra binding and enabled MAPS/realtime remains absent. CG-181 is partial; its external blocker remains recorded.

- **In-progress CG-181 (not accepted):** read-only Windows AV/realtime/signatures/cloud configuration/SENSE/ActiveStore firewall/system mitigation collection, projection, pagination and bilingual evidence-linked UI. Linux 564/564 after opt-in MAPS diagnostic. Initial CI run 46550281305 passed all three OS and real Chromium; real Windows reported realtime/MAPS disabled, SENSE stopped, firewall enabled, mitigations default-unverified. Expanded run 46550865045 passed all three operating systems and real Chromium; Windows real evidence again MAPS=0 (connectivity unavailable), SENSE stopped. See artifacts/cg181-ci-evidence.json. Blocked on an authorized Windows lab with onboarded MDE and enabled realtime/MAPS for positive vendor evidence; do not claim acceptance. Proceed with separate implementation checkpoints. See docs/engineering/CG-181_CHECKPOINT_AR.md.

- **Branch:** `codex/cg001-600`
- **Latest fully accepted checkpoint:** CG-180 (Codex) completed evidence-to-requirement traceability and prompt gating; validated in actual Chromium and all three CI platforms.
- **Latest requirements checkpoint:** CG-001..CG-600 have semantic scope/delivery triage. CG-001..CG-180 have current requirement-specific acceptance evidence and are the only rows labelled `acceptance-verified`.
- **Validation:** Linux local 560/560 passed; GitHub Actions run 46548429242 passed Windows, Ubuntu and macOS; actual Chromium checks passed with no page errors. See CG-180_CHECKPOINT_AR.md and artifacts/cg180-browser-qa.json. Not production validated.
- **Current integration:** the live UI includes every required CG-002 sidebar destination, a shared Achievements/traceability dashboard for CG-001..CG-1440, a central asset record with evidence-linked governance context, an evidence-readiness score, a Discover view for authorized observations, and a Settings view that states actual PC/collector/lab visibility boundaries. Unsupported integrations render an explicit evidence/visibility status instead of a simulated result.
- **Running preview:** `http://127.0.0.1:4313` from this worktree; first-run setup is required. QA data stays in an ignored, isolated data directory.
- **Published state:** `codex/cg001-600` is published on `origin` and is the shared Codex/Claude handoff branch. `HANDOFF.md` is the single canonical coordination notebook.

## Safe next work

1. Continue CG-188 after CG-187 checkpoint; review CG-186 expanded UI CI and revisit CG-181..CG-185 when authorized evidence is available. Do not promote partial work.
2. Promote only requirements whose complete acceptance boundary has current code, test and platform evidence.
3. Keep the Achievements ledger and Claude handoff current after every implementation phase.

## Handoff checklist

1. Fetch the target branch and inspect `git log`, `git status`, `AI_CLOUD_HANDOFF.md`, and this file.
2. Make a focused change and run `node scripts/requirements.js` and `node scripts/verify.js` when applicable.
3. Record the actual result, validation level, exact remaining task, and any external blocker here.
4. Commit the code, evidence, and this file together. Push only with authorization and never include secrets.
