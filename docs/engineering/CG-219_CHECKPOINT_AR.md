# CG-219 — مراجعة التعافي بعد حادث سلسلة توريد

يتحقق الأمر محليًا من إفادة التعافي بعد حادث Trivy الموثق في GHSA-69fq-xp46-6x23. يراجع الإصدار ونوع أداة التوزيع، ويطلب تثبيت المرجع على بصمة أو commit. تربط إفادتا التوقيع والمصدر البصمة نفسها، وترتبط إفادة المصدر أيضًا بالـcommit المحدد في GitHub Actions.

`node scripts/scanner-recovery.js <private-recovery-evidence.json> <new-private-decision.json>`

يتضمن الإدخال `component` و`version` و`pin` و`artifact_sha256`، وإفادتي `signature` و`provenance` المؤلفتين من `status` و`subject_sha256` و`evidence_sha256`. تتطلب إفادة المصدر لإجراءات GitHub حقل `source_commit`. يوثّق `exposure_review` حالة `cleared` أو `potential` وبصمة الدليل. عند احتمال تعرض سابق يلزم `rotation.evidence_sha256` حتى مع إصدار بديل.

يفحص الأمر اكتمال الإفادات وربطها. تُجرى المصادقة على التوقيع والمصدر وتدوير الاعتمادات في مسارات مخوّلة مستقلة. رمز الخروج 0 يعني أن الحالة جاهزة لمراجعة المالك، و3 يعني أن الأدلة الحالية تحجبها، و2 يعني تعذّر قراءة أو كتابة البيانات. اختُبرت حالات مصطنعة تشمل الإصدار المتأثر، والمرجع المتغير، ومصدرًا يشير إلى commit مختلفًا، وتدوير الاعتمادات بعد تعرض محتمل.

[إشعار Aqua Security الرسمي](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)
