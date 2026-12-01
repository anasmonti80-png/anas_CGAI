# CG-184 — EDR Tamper-Resilience Verification (تنفيذ جزئي؛ اعتماد غير مكتمل)

## ما نُفذ
- جامع قراءة فقط مستقل على Windows/macOS/Linux، يكتب ملفًا خاصًا ولا يرسل بيانات. Windows: IsTamperProtected وأحداث Defender 5013 (إعداد حُظر تغييره) و5007 (تغيير إعداد لا يعني تلاعبًا) بحد 2000 لسبعة أيام. macOS: الوضع من mdatp health وعينة محدودة لسجلات tamperProtection دون النص. Linux: mdatp health التفصيلية، Audit-only في Preview، لا ادعاء Block. لا أوامر تعطيل أو حذف.
- عقد أحداث وحفظ SQLite وAPI وصلاحيات قراءة محددة وشاشة ثنائية اللغة، حالة قديمة وغياب التغطية واضحة. فصل وضع Block المبلغ عنه عن منع مثبت. استقبال محاولات مصنفة (إيقاف الحساس، ملفات، Registry، استثناءات، سياسة) كبيانات المورّد.
- قاعدة CG-TAMPER-184 تنبيه مراجعة للأحداث 5013 أو سجلات المحاولة، لا لتغييرات 5007 وحدها، مع ربط ATT&CK ولا تنفيذ.
- استيراد اختياري محلي لتصدير Advanced Hunting عبر معرف جهاز SHA-256 مطابق (macOS/Linux من mdatp opt-in، Windows من تقرير CG-181 المرتبط). مرشح TamperingAttempt ونافذة عشرة أيام، بصمة الملف وإزالة التكرار؛ لا أوامر أو مسارات أو أسماء أجهزة من التصدير. النوع/النتيجة غير المعروفة تبقى مجهولة. لا مصادقة حية.

## التحقق
- سبعة اختبارات خاصة ناجحة: أوضاع المنصات، فصل الأدلة، قيود الإدخال، استدعاءات القراءة، SQLite/القدم والجمع المحلي الحقيقي، تنبيه المراجعة، والاستيراد. Linux المحلي أبلغ Defender غير مثبت؛ أُدخلت نتيجة حقيقية دون ادعاء حماية. التحقق الشامل مرتين 582/582 بلا فشل أو تخطٍ؛ اختبار التشغيل الشامل 216/216 ناجح؛ CI 46609475811 نجح على المنصات الثلاث وChromium الفعلي بلا أخطاء. Ubuntu 582/582 وWindows/macOS 581 ناجحًا واختبار منصة متخطى. Windows الفعلي Tamper Protection معطلة و5013 صفر و5007 تسعة؛ macOS/Linux Defender غير مثبت. لا دليل على منع. الأدلة artifacts/cg184-local-evidence.json وartifacts/cg184-ci-evidence.json.

## الاستخدام المصرح فقط
`node scripts/agent/collect-tamper-resilience.js <new-private-output.json> [--collect-binding]`

للتصدير المصرح به، يجلب المشغّل DeviceEvents حيث ActionType == TamperingAttempt مع Timestamp, DeviceId, DeviceName, ReportId, ActionType من مصدره المصرح به. ثم `node scripts/import-tamper-export.js <local-report> <authorized-export> <new-private-output> [CG-181-enriched-Windows-agent-report]`. لا يفسر AdditionalFields غير الموثقة. غياب الحدث لا يثبت غياب المحاولات.

## المراجع الرسمية
- https://learn.microsoft.com/en-us/defender-endpoint/tamper-protection-overview
- https://learn.microsoft.com/en-us/defender-endpoint/tamper-protection-windows-configure
- https://learn.microsoft.com/en-us/defender-endpoint/tamper-protection-macos-configure
- https://learn.microsoft.com/en-us/defender-endpoint/tamper-protection-linux-audit-mode
- https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceevents-table

## مانع الاعتماد
لا يوجد مختبر مرخص ومعتمد لإثبات Block فعلي على Windows/macOS أو Audit على Linux المدعوم في Preview، ولا تصدير حي مصرح به. يلزم إثبات أثر محاولة محددة مع حفظ الأدلة؛ لا تلاعب بحساس إنتاجي. الخطوة التالية المستقلة CG-185 طبقًا لتوجيه المالك، مع بقاء اعتماد CG-184 جزئيًا.
