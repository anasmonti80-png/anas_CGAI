# CyberGuard AI — Cross-Agent Progress

## Handoff protocol

Read this file and `AI_CLOUD_HANDOFF.md` before modifying the project. Treat the Git commit history as authoritative when this file and the branch disagree. Update this file in the same commit as each completed checkpoint.

## Current checkpoint

- **CG-194 — engineering verified / تحقق خارجي ناقص:** metadata-only offline OAuth token and session lifecycle inventory; exact hashed issuer/app/surface binding, signing-key/expiry and audience inventory, separate token/session rechecks, replay vs duplicate signals, scoped API and bilingual UI. No provider writes. Local focused tests 10/10, two full runs 628 pass/1 platform-only skip with zero failures, 229/229 smoke. Exact source 9e6b7df, CI 46652702879 passed Windows and Ubuntu 628 pass/1 skip; macOS 627 pass/2 skips; zero failures, 229/229 smoke each, actual Chromium bilingual CG-194 check and no page errors; matching fingerprints. Next CG-195; authorized real provider evidence absent. See docs/engineering/CG-194_CHECKPOINT_AR.md.

- **CG-193 — engineering verified / تحقق خارجي ناقص:** offline read-only Entra risk-adaptive CA import, reported policy and sign-in results, hidden/unknown distinction, required P2/Entra Suite licensing coverage, emergency direct exclusions and independently evidenced tested break-glass; bilingual UI, no automatic broad block or provider write. Six focused tests and two access-scope tests passed 8/8. Local full suite 620 pass/1 platform-only skip, zero failures twice on final source; 227/227 smoke.  Exact source a7a9cd0d19723cbd842d3547b4a9b8e3bd36a4b0, CI run 46647767644: Ubuntu and Windows completed successfully (620 pass/1 platform-only skip each, 227/227 smoke, matched source fingerprint); actual Ubuntu Chromium passed CG-193 Arabic/English with no page errors. macOS job 142643464158 completed successfully (619 pass/2 platform-only skips, zero failures, 227/227 smoke), matching exact source. Engineering checkpoint verified; external acceptance remains partial. See artifacts/cg193-ci-evidence.json. Next independent engineering CG-194. Authorized enterprise lab remains missing. See docs/engineering/CG-193_CHECKPOINT_AR.md.

- **CG-192 implementation verified (partial acceptance):** CG-192 engineering verified on recovered source a26b9fee21f8c406ba09e1754a3247cac6e8089c; identical source fingerprint b8e612a9651e8e15076053b6bb58d80f84138c58bd14f6e8d3ad102d9dbd10c7. Actual local Linux Node/SQLite: 614 pass, 1 platform-only skip, zero fail; 225/225 smoke; actual GitHub Actions 46624126171 Windows and Ubuntu 614 pass/1 skip, macOS 613 pass/2 skips, each 225/225 smoke, real Chromium Arabic/English and no page errors. Local Chromium executable is incomplete; actual CI browser evidence is authoritative. Authorized live Entra sign-in/registration/CA and emergency/legacy pilot evidence absent. Acceptance partial; do not promote. See artifacts/cg192-ci-evidence.json and docs/engineering/CG-192_CHECKPOINT_AR.md. Next sequential available engineering: CG-193.

- **CG-191 implementation (partial):** Native Windows LAPS policy precedence and bounded event metadata, rotation/backup projection, source-bound AD/Entra authority inventory, bilingual UI. 11/11 focused, two local full runs 609 pass/1 skip, 223/223 smoke. Actual CI 46621395426 Windows/Ubuntu/macOS and Chromium succeeded. Real Windows native policy not configured, log collected zero events, no credential collected. No authorized positive AD/Entra evidence. Next CG-192.

- **CG-190 implementation (partial):** source-reported PAW policy, separate identity and corporate managed dedicated hardened device, bounded scoped independent exceptions; no exceptions for personal/unmanaged/shared account, no provider writes. Four focused tests passed; first CI failed global CG-110 missing mapping, corrected. 12/12 focused, two local full runs 604 pass/1 skip, 222/222 smoke; CI 46618141976 Windows, Ubuntu, macOS (603 pass/2 skips) and Chromium succeeded; actual enterprise enforcement unverified. Next CG-191.

- **CG-189 implementation (partial):** after recovery, exact source 9d6e48e CI 46615866690 Windows/Ubuntu passed (600 pass/1 skip each, 0 failures), 221/221 Ubuntu smoke and real Chromium both languages. macOS completed successfully (599 pass/2 skips, zero failures). General response boundary and persistent hold verified internally; no authorized enterprise source or privilege grant. Next CG-190; rerun the requirements generator once local environment returns. See docs/engineering/CG-189_CHECKPOINT_AR.md.

- **CG-188 implementation:** approved normalized policy mapping, actual protection vs desired state, delivery and freshness status, conflict and overlapping authority gates for ASR/CFA/platform independent reviews, bilingual dashboard, no execution. Four focused tests; two local full runs 597 pass/1 Windows-only skip and 220/220 smoke. Actual CI 46613954625 passed all three OS and Chromium. Live authorized enterprise source remains absent. Next CG-189; target CG-900.

- **CG-187 implementation:** Secure Boot, TPM, system disk encryption/protection, recovery counts only; escrow unverified. Review-only recovery procedure/restore/rollback and independent admin. Local 593 pass/1 Windows-only skip, 219/219 smoke; CI 46612624987 all three OS and Chromium passed. Actual Windows Secure Boot off, TPM absent, unencrypted disk, zero recovery protectors and no keys collected.

- **CG-186 accepted (read-only assessment scope):** actual VBS/Credential Guard and hardware/OS/role status, limitations; CI 46611512654 and 46612624987 all three OS and Chromium passed including expanded edition/license/VM UI. Actual VBS running, CG disabled/not running; no license or prevention claim.

- **CG-185 implementation:** Read-only Windows App Control posture and optional CiTool, bounded Code Integrity and MSI evidence, software review candidates, audit-first kernel/user pilot, compatibility/legacy/rollback and independent review, bilingual UI. Four focused local tests passed; two local runs 586 pass/1 Windows-only skip and 218/218 smoke; Actual CI 46610632847 all three OS and Chromium passed. Real Windows kernel enforced/user off, four policies, no audit/block events or vulnerable-driver prevention proof. No authorized positive pilot. Next CG-186; target CG-900; fully accepted prefix CG-180.

- **CG-184 implementation:** Cross-platform read-only tamper mode, bounded evidence, Windows 5013/5007 separated, macOS sample, Linux preview Audit only, reported attempts and hash-bound offline Advanced Hunting export, review-only alert, bilingual UI. Seven focused and two local full suites 582/582 passed, 216/216 smoke checks passed; actual CI 46609475811 all three platforms and Chromium passed. Real Windows tamper mode disabled; Linux/macOS Defender not installed. Authorized positive lab evidence absent. Next CG-185; target CG-900; fully accepted prefix CG-180.

- **CG-183 implementation:** CFA read-only mode, custom protected folders, allowed application inventory and bounded audit evidence; bilingual UI, independent admin review, Audit before Block, no execution, backup limitation. Three focused tests and local 575/575 passed twice; actual Windows and Ubuntu/Chromium CI 46607965104 green, CFA disabled/zero events; original macOS cancelled, subsequent integrated macOS CI 46609475811 passed CG-183 targeted tests. No enterprise pilot. Next independent implementation CG-184; target CG-900, accepted prefix CG-180.

- **CG-182 implementation:** ASR read-only rule modes, minimized exclusion names and bounded 7-day event collection, audit-first pilot proposal, business-impact gates, distinct second-admin review, no execution, and bilingual Sources UI. Four focused tests and local verify→requirements→verify 572/572 passed. Actual all three OS CI 46606761765 and Chromium passed. Real collected rule and event count zero; no authorized actual ASR pilot or write integration. Target CG-900. The current fully accepted prefix remains CG-180.

- **Phase target:** CG-900, following sequential implementation and separate evidence-gated acceptance; external lab blockers do not halt independent engineering. CG-181 added an opt-in hashed Entra device binding, offline MDE Machines export import and source-reported health projection. Eight CG-181 tests passed (synthetic fixtures and actual local CLI/ingest); local verify→requirements→verify passed 568/568; CI run 46604155213 passed Windows/macOS/Ubuntu and real Chromium. Windows actual MAPS off and SENSE stopped; portal unverified. Evidence artifacts/cg181-mde-import-ci-evidence.json. Live licensed MDE lab with unique Entra binding and enabled MAPS/realtime remains absent. CG-181 is partial; its external blocker remains recorded.

- **In-progress CG-181 (not accepted):** read-only Windows AV/realtime/signatures/cloud configuration/SENSE/ActiveStore firewall/system mitigation collection, projection, pagination and bilingual evidence-linked UI. Linux 564/564 after opt-in MAPS diagnostic. Initial CI run 46550281305 passed all three OS and real Chromium; real Windows reported realtime/MAPS disabled, SENSE stopped, firewall enabled, mitigations default-unverified. Expanded run 46550865045 passed all three operating systems and real Chromium; Windows real evidence again MAPS=0 (connectivity unavailable), SENSE stopped. See artifacts/cg181-ci-evidence.json. Blocked on an authorized Windows lab with onboarded MDE and enabled realtime/MAPS for positive vendor evidence; do not claim acceptance. Proceed with separate implementation checkpoints. See docs/engineering/CG-181_CHECKPOINT_AR.md.

- **Branch:** `codex/cg001-600`
- **Latest fully accepted checkpoint:** CG-180 (Codex) completed evidence-to-requirement traceability and prompt gating; validated in actual Chromium and all three CI platforms.
- **Latest requirements checkpoint:** CG-001..CG-600 have semantic scope/delivery triage. CG-001..CG-180 plus independent CG-186 have current requirement-specific acceptance evidence (181 IDs, contiguous prefix 180).
- **Validation:** Linux local 560/560 passed; GitHub Actions run 46548429242 passed Windows, Ubuntu and macOS; actual Chromium checks passed with no page errors. See CG-180_CHECKPOINT_AR.md and artifacts/cg180-browser-qa.json. Not production validated.
- **Current integration:** the live UI includes every required CG-002 sidebar destination, a shared Achievements/traceability dashboard for CG-001..CG-1440, a central asset record with evidence-linked governance context, an evidence-readiness score, a Discover view for authorized observations, and a Settings view that states actual PC/collector/lab visibility boundaries. Unsupported integrations render an explicit evidence/visibility status instead of a simulated result.
- **Running preview:** `http://127.0.0.1:4313` from this worktree; first-run setup is required. QA data stays in an ignored, isolated data directory.
- **Published state:** `codex/cg001-600` is published on `origin` and is the shared Codex/Claude handoff branch. `HANDOFF.md` is the single canonical coordination notebook.

## Acceptance and external gaps

- Fully accepted: 181 IDs (contiguous CG-001..CG-180 and read-only CG-186). Engineering verified through CG-192; target CG-900.
- External verification missing: CG-181..CG-185 and CG-187..CG-192; detailed per-ID conditions are in the canonical HANDOFF.md register and REVIEWED_SUBSETS.json. No acceptance promotion.
- CG-193 engineering verified; CG-194 next; external verification remains missing.

## Safe next work

1. Implement CG-194; CG-193 CI 46647767644 all three platforms and Chromium succeeded; CG-192 recovered source CI 46624126171 succeeded on all three platforms. CG-191 CI 46621395426 passed all platforms; CG-190 CI 46618141976 passed all platforms; CG-189 CI 46615866690 passed all platforms. Generator restored and rerun. Revisit CG-181..CG-185 and CG-187..CG-193 when authorized evidence is available. Do not promote partial work.
2. Promote only requirements whose complete acceptance boundary has current code, test and platform evidence.
3. Keep the Achievements ledger and Claude handoff current after every implementation phase.

## Handoff checklist

1. Fetch the target branch and inspect `git log`, `git status`, `AI_CLOUD_HANDOFF.md`, and this file.
2. Make a focused change and run `node scripts/requirements.js` and `node scripts/verify.js` when applicable.
3. Record the actual result, validation level, exact remaining task, and any external blocker here.
4. Commit the code, evidence, and this file together. Push only with authorization and never include secrets.
