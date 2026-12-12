# CyberGuard AI — Cross-Agent Progress

## Handoff protocol

Read this file and `AI_CLOUD_HANDOFF.md` before modifying the project. Treat the Git commit history as authoritative when this file and the branch disagree. Update this file in the same commit as each completed checkpoint.

## Current checkpoint

- **CG-181 — strict acceptance recheck:** Live local Windows collection and ingest succeeded. MAPS is configured, but the non-elevated connectivity diagnostic failed and the machine lacks an active enrolled MDE sensor and Entra device binding. Acceptance remains at 181/1,440. Resume with authorized CG-181 lab evidence.

- **CG-240 — local engineering verified:** GitHub, HTML, feed and tool evidence remain isolated as untrusted data. Invalid cloud output is rejected and audited without content. CG-237 through CG-239 published CI succeeded.

- **CG-239 — local engineering verified:** AI drafts expire, promotion rechecks current scope and evidence, and a rejected promotion leaves no request or job. Authorized deployment separation remains pending.

- **CG-238 — local engineering verified:** Research reports expose drafts, stale reviews, unconfirmed sources and missing metadata. NIST CSF 2.0 final and SP 800-189 Rev. 1 draft references checked.

- **CG-237 — local engineering verified:** Policy review measures false positives, attributed outages, median restoration and latency. Provider promotion enforcement and rollback evidence remain pending. CG-236 published CI succeeded.

- **CG-236 — local engineering verified:** Authorized passive lab and staging protection results separate event, source decision and P95 latency evidence. Actual provider measurements remain pending.

- **CG-235 — local engineering verified:** CFA and LSASS ASR mappings include current evidence, passive review outcome and asset owner. CG-234 published CI succeeded.

- **CG-234 — local engineering verified:** Coverage gaps show five telemetry channels, sources' last activity and gaps by asset, site and reported network. CG-230, CG-232 and CG-233 published CI succeeded.

- **CG-233 — local engineering verified:** Windows protection shows six states, with recent matching CFA or ASR observations required for enforcement or audit. Authorized endpoint evidence remains pending.

- **CG-232 — local engineering verified:** Critical infrastructure dispatch requires a current bound composite plan with dual approval and out-of-band evidence; selected roles also require a maintenance window. CG-229 and CG-231 published CI succeeded.

- **CG-231 — local engineering verified:** Legacy asset evidence for segmentation, allowlisting, jump host, monitoring and replacement plan. Residual risk remains open. Authorized deployment evidence pending.

- **CG-230 — locally verified research status:** Rev. 4 initial public draft, publication and comment-close dates from NIST. The policy baseline remains Rev. 3. API and bilingual Chromium checked.

- **CG-229 — local engineering verified:** OT ownership and process impact, direct/connected-port shutdown guards, dispatch revalidation and rejection of superseded safety approval. Authorized OT records remain pending.

- **CG-228 — local engineering verified:** Signed backup digest verification and snapshot lock/key-change evidence; conflicting integrity and restore reports are separated. CG-226 and CG-227 published CI succeeded.

- **CG-227 — local engineering verified:** Clean-room network and exercise evidence, independent approval, and early-reconnection review. Authorized lab and actual approval evidence remain open.

- **CG-226 — local engineering verified:** Early ransomware signal correlation for the same asset and time window, with evidence links and no automatic isolation. External evidence remains open.
- **Faster verification:** Syntax now compiles all 420 files without running them in one Node parser process. Observed full local batch dropped from 50.5 to 30.9 seconds. 710 passed, zero failed, one Linux-only skip. The audit covered 1440 IDs with 239 linked local passes.

- **CG-225 — local engineering verified:** Recovery drill evidence with snapshot/boot/directory/key metadata, timestamp validation and stale-state handling. Added reusable concurrent verification, smoke and browser checks followed by traceability/audit. CG-222 through CG-224 published CI succeeded. External restore evidence remains open.

- **CG-224 — local engineering verified:** Backup survivability by copy and access cycle, with reported restore evidence separated from inventory. Local 709 passed, zero failed; 249/249 smoke and bilingual Chromium. External recovery evidence remains open.

- **CG-223 — local engineering verified:** NIST ransomware evidence layers in Threats, with source freshness and unknown permissions, response, and restore evidence shown. 709 passed, zero failed, 249/249 smoke and bilingual Chromium. Authorized environment evidence remains open.

- **CG-222 — local contract tested:** Checkov container template preflight, restricted resources and safe refusal with Docker engine down. 709 passed, zero failed, 249/249 smoke. Actual container execution NOT_TESTED.

- **CG-221 — local engineering verified:** Version-specific dependency review with security policy, release cadence, license and advisory evidence; stale or incomplete evidence stays in review. 708 passed, zero failed, 249/249 smoke. GitHub Actions succeeded for CG-219 and CG-220.

- **CG-220 and full inventory audit:** Signed update and rollback preflight tested with local packages. All 1,440 IDs audited for declared test links; one Linux-only test explicitly skipped on Windows. 706 passed, zero failed, 249/249 smoke. All acceptance changes remain evidence-gated.
- **Batch command:** After `node scripts/verify.js` and `node scripts/requirements.js`, run `node scripts/audit-requirement-tests.js 201 300 <new-output.json>` for a 100-ID report, or pass `1 1440` for the entire inventory.

- **CG-219 — local engineering verified:** Scanner artifact recovery check with advisory, immutable pin, signature/provenance binding and exposure/rotation review. 703 passed, zero failed, one Linux-only skip; 249/249 smoke. Authorized incident evidence still needed.

- **CG-218 / second 100-ID audit:** Local Trivy SchemaVersion 2 minimization and optional SBOM. Batch CG-201..CG-300 shows 18 partial with passing references, 82 planned without one; no acceptance promoted.

- **CG-217 / 100-ID verification:** Offline Checkov report gate checked with synthetic reports. CG-101..CG-200 all have passing local references. 81 formally accepted in that range, 19 partial; total acceptance remains 181. One CG-180 test name corrected. Exact CG-215/216 Windows and Ubuntu passed; macOS cancelled.

- **CG-216 — local engineering verified:** Cloud collection budget before activation, with explicit scope, quota, declared credentials, unit costs and storage. 697 passed, zero failed, one Linux-only skip; 249/249 smoke and bilingual Chromium. Published CI and actual quota/credential/billing evidence remain pending.

- **Published CI:** CG-213 (48820452053) and CG-214 (48821067046) passed Windows, Ubuntu and macOS. The native Windows App Control test returned to passing on these published checkpoints.

- **CG-215 — local engineering verified:** Requires current source evidence and full read scope for the defensive cloud evidence graph. External observation supports entry reachability only. 696 passed, zero failed, one Linux-only skip; 249/249 smoke and bilingual Chromium. Published CI and authorized external evidence pending.

- **CG-214 — local engineering verified:** Scoped cloud data metadata for databases, buckets and secret stores. Shows public access, owner/classification, encryption bypass reports and conflict/staleness. 695 passed, zero failed, one Linux-only skip; 249/249 smoke and bilingual Chromium. Authorized provider evidence pending.

- **CG-213 — local engineering verified:** Entra risk policies, service principals, OAuth bindings and AWS/GCP IAM evidence in a common read-only view. 694 passed, zero failed, one Linux-only skip; 248/248 smoke and bilingual Chromium. CG-212 CI passed Ubuntu and macOS; Windows hit the pre-existing CG-185 collector timeout. CG-213 caps parallel Windows suites while retaining the native test and requires published confirmation.

- **CG-212 — local engineering verified:** AWS service enablement by account and Region, observed EKS/S3/RDS counts and pricing sources. Withholds the percentage for incomplete scope. 693 passed, zero failed, one Linux-only skip; 247/247 smoke and bilingual Chromium passed. Authorized AWS controls and billing evidence remain pending.

- **CG-211 — local engineering verified:** Local Prowler 5.3.0 AWS OCSF 1.3.0 import, strict account/profile validation, minimized telemetry and bilingual Cloud display. Windows 692 passed, zero failed, one Linux-only skip; 247/247 smoke and local bilingual Chromium. Authorized live evidence and other provider profiles remain open.

- **Published CI (2026-12-11):** CG-210 run 48812637437 passed Windows, Ubuntu and macOS. The CG-209 exact-source run 48811990677 passed Windows and Ubuntu; macOS was cancelled.

- **CG-210 — local engineering verified:** Central asset NAC trust evidence with 802.1X certificate, MDM and EDR results, owner context, and separate emergency review. Scoped read-only API and bilingual Network Map. Local Windows 690 passed, 0 failures, one platform skip; 247/247 smoke and bilingual Chromium passed. CI and authorized external evidence pending.

- **CG-209 — local engineering verified:** Reuses the existing rule lease and connector evidence. Distinguishes reported closure within TTL, within grace, late and unverified; exposes VoIP/DNS/AD and recovery references. Local Windows 688 passed, one platform skip, no failures; 246/246 smoke and bilingual Chromium passed. Exact-source CI and external evidence pending.

- **CG-208 — published verification:** Published source 455619c passed Windows, Ubuntu and macOS in CI 48811361232, with 246/246 smoke checks each and CG-208 bilingual Chromium. Authorized external evidence remains pending.

- **CG-208 — local engineering verified:** Offline paired IPv4/IPv6 intent evidence, dual-stack coverage and explicit RA Guard/Neighbor Discovery states. Local 687 passed, 0 failed, 1 platform-only skip; 246/246 smoke and bilingual Chromium passed. No effective enforcement claim. CI and external evidence pending. See docs/engineering/CG-208_CHECKPOINT_AR.md.

- **CG-181 clock validation (2026-12-11):** Reused the application clock when validating Windows portal evidence. Focused 9/9 and full Windows 685 pass, 0 fail, 1 Linux-only skip. CI 48808982428 passed all three platforms and the new test on each. No authorized enrolled Windows endpoint or matching Machines export available. No new acceptance.

- **2026-12-11 CG-101..CG-180 evidence audit:** 284 references matched 274 executed passing named tests across 80 IDs. Corrected references for CG-111 and CG-180. Full verification 684 passed, 0 failed, 1 platform-specific skip. See artifacts/cg101-180-reference-audit-2026-12-11.json. No acceptance promoted.

- **2026-12-11 CG-001..CG-100 audit:** Matched 326 Windows pass references and one exact-source Ubuntu native reference; 100 IDs, 327 references. CG-100 focused 2/2 and bilingual Chromium passed with synthetic OT evidence. Smoke 245/245. Published source 9c7b6cc passed CI 48807458417 on Windows, Ubuntu and macOS, including bilingual Chromium. No advancement beyond first open CG-181. See docs/engineering/REVALIDATION_CG001_100_2026-12-11_AR.md.

- **2026-12-05 prior-work revalidation (CG-010/CG-111):** 684 passed, 1 skipped, zero fail; 245/245 smoke. Added actual upgrades from 61 historical SQLite versions and acceptance-file reference checking. Fixed missing migration-history detection, leaked Windows file handle on failed startup, and Gregorian timestamp serialization across 12 PowerShell collectors. Real recollected Windows report was accepted in an isolated memory database. New-source CI pending; no new acceptance. See `docs/engineering/REVALIDATION_2026-12-05_AR.md`.
- **Current owner order:** target CG-1440 (requested intermediate ambition CG-600), strict sequential acceptance with prior-work audit. CG-181 remains the first external acceptance gap; the older permission to proceed past it is superseded. Do not claim all prior behavior or all 1,440 requirements were exercised merely because the full local test suite passed.
- **Historical CI correction:** c6dbbe1 run 47333131417 passed Windows, Ubuntu, macOS and Ubuntu Chromium. The older CG-207 pending-CI note below predates this check.

- **CG-207 — local engineering verified:** Offline staging review separates IDS quality and limits, rollback evidence, and independently referenced inline IPS reports. Windows local 677 passed, one skip, zero failures, 245/245 smoke and bilingual Chromium passed. CI and external evidence pending. See docs/engineering/CG-207_CHECKPOINT_AR.md.

- **CG-206 — engineering verified:** Exact source c2e5516 in CI 47332632088: Ubuntu and Windows 674 pass/1 skip; macOS 673 pass/2 skips; zero failures, 244/244 smoke each and bilingual Chromium passed CG-205 and CG-206. External evidence remains open. Evidence: artifacts/cg206-ci-evidence.json.

- **CG-205 — engineering verified on corrected source:** Exact source c2e5516 in CI 47332632088: Ubuntu and Windows 674 pass/1 skip; macOS 673 pass/2 skips; zero failures, 244/244 smoke each and bilingual Chromium passed CG-205 and CG-206. External evidence remains open. Evidence: artifacts/cg206-ci-evidence.json.

- **CG-204 — engineering verified:** Exact source 20166f3 in CI 47096183650: Windows and Ubuntu 670 pass/1 skip; macOS 669 pass/2 skips. Zero failures, 242/242 smoke each, bilingual Chromium passed. Authorized external evidence remains open. Evidence: artifacts/cg204-ci-evidence.json.

- **CG-203 — engineering verified:** Exact source 15d5a22 in CI 47095658821: Windows and Ubuntu 668 pass/1 skip; macOS 667 pass/2 skips. Zero failures, 241/241 smoke each, bilingual Chromium passed with no page errors. Authorized external evidence remains open. Evidence: artifacts/cg203-ci-evidence.json.

- **CG-202 — engineering verified:** Exact source 27862ad in CI 47094981339: Windows and Ubuntu 665 pass/1 skip; macOS 664 pass/2 skips; zero failures, 240/240 smoke each and bilingual Chromium passed. Authorized external evidence remains missing. Evidence: artifacts/cg202-ci-evidence.json.

- **CG-201 — engineering verified:** Exact source b723c0a in CI 47094121572: Windows and Ubuntu 662 pass/1 skip; macOS 661 pass/2 skips; zero failures, 239/239 smoke each and bilingual Chromium passed. Authorized external evidence remains missing. Evidence: artifacts/cg201-ci-evidence.json.

- **CG-200 — engineering verified:** Exact source 1bec6f5 passed CI 47093294716 on Windows and Ubuntu (659 pass, 1 skip), and macOS (658 pass, 2 skips), zero failures and 238/238 smoke on each. Bilingual Ubuntu Chromium passed without page errors. External domain evidence remains missing. Evidence: artifacts/cg200-ci-evidence.json.

- **CG-199 — engineering verified:** Exact source 5e6ae56 passed CI 47092174362 on Windows and Ubuntu (656 pass, 1 skip), and macOS (655 pass, 2 skips), zero failures and 237/237 smoke each. Ubuntu Chromium passed both languages with no page errors. Authorized external evidence remains missing. Evidence: artifacts/cg199-ci-evidence.json.

- **CG-198 — engineering verified / تحقق خارجي ناقص:** Exact source 7f22f14 passed GitHub Actions run 47091136836 on Windows and Ubuntu (653 passed, 1 skipped) and macOS (652 passed, 2 skipped), zero failures and 236/236 smoke checks on each. Ubuntu Chromium passed Arabic and English with zero page errors. Authorized resolver and encrypted application evidence still missing. Evidence: artifacts/cg198-ci-evidence.json.

- **CG-197 — engineering verified / تحقق خارجي ناقص:** Exact source 247e0af passed GitHub Actions run 46660535260 on Windows and Ubuntu (650 passed, 1 skipped), and macOS (649 passed, 2 skipped), zero failures and 235/235 smoke checks on each. Ubuntu Chromium and actual isolated loopback BIND RPZ passed. Authorized external resolver evidence is still missing. Evidence: artifacts/cg197-ci-evidence.json. Next CG-198.

- **CG-196 — engineering verified / تحقق خارجي ناقص:** offline metadata-only emergency account governance, 90-day drill and independent recovery dependencies, persistent deduplicated high-priority use/factor/privilege alerts, dual source-reported independent authorized approval and surviving-path review hold, no raw credentials or provider writes. Local focused 9/9, CG-110 mapping/feature 15/15, full twice 642 pass/1 platform-only skip, zero fail after mapping correction, 233/233 smoke; Exact source ccac536 CI 46657036904 passed Windows and Ubuntu 642 pass/1 skip; macOS 641 pass/2 skips, zero failures, 233/233 smoke each, actual Chromium bilingual CG-196 check and no page errors; matching fingerprints. Next CG-197; authorized actual emergency account evidence absent. See docs/engineering/CG-196_CHECKPOINT_AR.md.

- **CG-195 — engineering verified / تحقق خارجي ناقص:** offline metadata-only service-account/application credential and role inventory, hashed identifiers, expiry/lifetime policy, partial coverage not zero, reported role breadth, evidence-bound recommendation of managed identity or workload federation, no raw credentials or provider writes. Local focused 9/9, full twice 635 pass/1 platform-only skip, zero fail, 231/231 smoke; Exact source bfb9779 CI 46654612814 passed Windows and Ubuntu 635 pass/1 skip; macOS 634 pass/2 skips, zero failures, 231/231 smoke each, actual Chromium bilingual CG-195 check and no page errors; matching fingerprints. Next CG-196; authorized IAM evidence absent. See docs/engineering/CG-195_CHECKPOINT_AR.md.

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
