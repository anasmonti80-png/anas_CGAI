# CG-221 — مراجعة صيانة التبعيات ورخصها

`node scripts/dependency-review.js <private-sbom.json> <private-evidence.json> <new-private-review.json>`

يربط الأمر مكونات CycloneDX أو SPDX بأدلة الإصدار نفسه عبر PURL. يسجل الرخصة، وسياسة الإبلاغ الأمني، وحالة الصيانة، ووتيرة الإصدار، ومعرفات بلاغات CVE/GHSA المفتوحة، وحالة مراجعة إعادة التوزيع. يبقى المكوّن للمراجعة عند غياب أي دليل مطلوب أو تقادم الدليل لأكثر من 90 يومًا.

ملف الأدلة مصفوفة سجلات، لكل سجل `purl` و`observed_at` ببصمة زمن UTC و`source_sha256`، و`security_policy` و`maintenance` و`release_cadence_days` و`advisory_coverage` و`open_advisories` و`redistribution`. سجّل دليلًا للإصدار والنطاق محل المراجعة. يمكن الاستناد إلى OpenSSF Scorecard عند مراجعة الصيانة وسياسة الأمان، وإلى نشرات المزوّد للتحقق من البلاغات.

رمز الخروج 0 يعني اكتمال البيانات المعروضة لمراجعة المالك، و3 يعني وجود بند يمنع التقدم، و2 يعني تعذّر قراءة أو كتابة البيانات. سلطة إعادة التوزيع تأتي من المراجعة المعتمدة. يلزم التحقق الفعلي من تبعيات الإصدار المقصود قبل القبول.

[فحوص OpenSSF Scorecard](https://github.com/ossf/scorecard/blob/main/docs/checks.md) · [نشرات الأمان في GitHub](https://docs.github.com/en/code-security/concepts/vulnerability-reporting-and-management/repository-security-advisories)
