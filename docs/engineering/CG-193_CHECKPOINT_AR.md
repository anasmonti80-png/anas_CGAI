# CG-193 — Risk-Adaptive Conditional Access (قيد التحقق)
## النطاق والتطبيق
- محول Graph محلي للقراءة فقط، لسياسات Conditional Access وسجلات الدخول من Entra؛ لا اتصال بـ Graph أو تغيير للسياسات. يفصل خطورة تسجيل الدخول لحظتها عن الخطورة المجمعة وحالة الخطورة والنتيجة الفعلية المبلغ عنها. hidden / unknown ليست none؛ غياب مصفوفة appliedConditionalAccessPolicies يعني عدم توفر الرؤية، وليس عدم تطبيق السياسة.
- مصفوفة للسياسات: enabled / report-only / disabled / unknown؛ شروط خطورة الدخول والمستخدم منفصلة، وشروط مفقودة أو مختلطة تُبرز للمراجعة. يعرض النطاق والتقييدات، الاستثناءات المباشرة (معرفات مجزأة)، الاستثناءات غير المحلولة، ضوابط المنح والمشغل AND/OR، والنتائج المبلغ عنها لكل سياسة. لا يحاكي محرك Entra ولا يستنتج فعالية الحظر من تعريفه.
- الترخيص المطلوب Microsoft Entra ID P2 أو Entra Suite، مع تغطية المستخدمين في النطاق ودليل مصدر مُراجع؛ لا استنتاج ترخيص من وجود الحقول. تسجيل الدخول المخفي أو دليل الترخيص غير المكتمل يمنع مراجعة تجربة الانتشار.
- مراجعة الطوارئ: حسابان على الأقل، مُبلّغ عنهما مستقلان cloud-only، Global Admin، مراقبان، اختبار خلال 90 يومًا مع دليلين مختلفين. يلزم استثناء مباشر لكل حساب جاهز في كل سياسة خطورة مفعلة أو في وضع التقرير؛ لا يعتبر عضوية مجموعة غير محلولة إثباتًا. نطاق الحظر الواسع يبرز للمراجعة؛ لا يُنشئ أمر حظر أو استثناء أو ينفذه. حتى عند استيفاء الأدلة المحلية، أقصى توصية مراجعة تجربة report-only، وليست الموافقة أو التنفيذ.
- واجهة Identity عربية/إنجليزية، API GET للمسؤول والمحلل كامل النطاق فقط. حالة المصدر القديم أو الملغى تمنع إسقاط القيم الحالية. لا يحفظ أسماء المستخدمين أو عناوين الشبكة أو محتوى السجل الخام أو رموز الوصول.
## تشغيل الاستيراد (تصدير مخول فقط)
`node scripts/conditional-access-risk.js --tenant-id <GUID> --authorization-ref <مرجع-غير-سري> --start <UTC> --end <UTC> --policies policies.json --signins signins.json --context context.json --output minimized.json`
تحتاج المصفوفات إلى خاصية value؛ وجود nextLink يعني تغطية جزئية. حد 200 سياسة و500 سجل دخول (90 يومًا)؛ يرفض المدخلات/الناتج فوق الحدود دون قص صامت. context اختياري:
- license: tier (p2/entra-suite/p1/free/unknown), coverage (all-in-scope/partial/unknown), evidence_sha256 (SHA-256 أو null).
- emergency_accounts: principal_sha256, cloud_only, global_admin, independent, monitored, tested_at (UTC أو null), evidence_sha256. احسب معرف الحساب SHA256 من SHA256(tenant GUID lowercase) + ':principal:' + lower-case ID. احفظ خريطة الأسماء لدى المشغل فقط. لا تُدخل أسرارًا. كل هذه إشارات بحسب المصدر ولا تثبت الإنفاذ.
## التحقق
ستة اختبارات CG-193 مركزة + اختبارا النطاق. تم اختبار فشل الميزة قبل التنفيذ، ثم فشل حالة غياب تعريف شروط الخطورة وتم إصلاحها. ثمانية اختبارات مركزة 8/8 وفحص تشغيل 227/227؛ المجموعة الشاملة على المصدر النهائي مرتين 620 ناجحًا و1 متخطى خاص بمنصة وصفر فشل. البصمة 0078ff3e4dcbf15fec3a25aa7db4568ef01b55091c3d5df32bf5d39b27dfb83a. لا نعلن تحقق CI قبل تشغيل المصدر المنشور نفسه. الدليل artifacts/cg193-local-evidence.json. Chromium المحلي غير متاح بسبب الملف التنفيذي الناقص؛ مطلوب CI حقيقي على Ubuntu وWindows وmacOS وChromium.
## دليل CI الفعلي إلى الآن
التزام المصدر a7a9cd0d19723cbd842d3547b4a9b8e3bd36a4b0، التشغيل 46647767644: Windows وUbuntu انتهيا بنجاح كامل، 620 ناجحًا و1 متخطّى خاص بمنصة وصفر فشل لكل منهما، 227/227 فحص تشغيل لكل منهما. Chromium الحقيقي على Ubuntu أظهر نجاح cg193_conditional_access_risk_ui بالعربية والإنجليزية دون أخطاء صفحة، وبصمة المصدر مطابقة للتحقق المحلي. macOS في قائمة الانتظار (الوظيفة 142643464158). لا ترقية لحالة الاعتماد، ولا CG-194 قبل استكمال macOS والتحقق من سجله. الدليل artifacts/cg193-ci-evidence.json.
## مراجع Microsoft الرسمية
- https://learn.microsoft.com/en-us/entra/id-protection/howto-identity-protection-configure-risk-policies
- https://learn.microsoft.com/en-us/entra/identity/conditional-access/howto-conditional-access-policy-risk
- https://learn.microsoft.com/en-us/graph/api/resources/signin?view=graph-rest-1.0
- https://learn.microsoft.com/en-us/graph/api/resources/conditionalaccessconditionset?view=graph-rest-1.0
- https://learn.microsoft.com/en-us/graph/api/signin-get?view=graph-rest-1.0
- https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access
## المتبقي
قيد التحقق وفق السجل: macOS في تشغيل CI 46647767644 على نفس بصمة المصدر؛ Windows وUbuntu وChromium مثبتة. لا انتقال إلى CG-194 قبل إنهاء التحقق الهندسي المتاح. تحقق خارجي ناقص: مختبر Entra مرخص ومخول مع إشارات دخول فعلية، تقييم CA من المورد، تغطية ترخيص موثقة واستثناءات/اختبارات طوارئ مستقلة وتجربة report-only. لا كتابة إنتاجية ولا اعتماد كامل من بيانات اصطناعية.
