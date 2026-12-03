# CG-202 — وضع حماية الويب والمتصفح

تعرض صفحة الثغرات إعدادات Safe Browsing أو SmartScreen، ووضع Network Protection، وسياسات الإضافات والتنزيلات. تظل حالة التدقيق منفصلة عن وضع الحجب، ولا استنتاج لمنع حقيقي من جرد الإعدادات. مصدر السياسة ونطاقها وتوقيتها جزء من التقييم.

تميّز اللوحة بين انكشاف خدمة الإدارة المعلن في جرد أو سياسة، والانكشاف الذي يبلغ عنه مصدر خارجي مخوّل. تظهر الإشارات المشبوهة كمراجعة معزولة مطلوبة، أو حالة مراجعة أبلغ عنها المصدر مع مرجع دليل. يرفض المستورد عنوان الخدمة الخام أو رابطها، وحالة مراجعة من بيئة غير معزولة. لا يوصل النظام إلى الخدمات ولا يفتح روابطها.

`node scripts/browser-posture.js --input authorized-evidence.json --output telemetry.json`

يوضح [مثال الاختبار](../../tests/helpers/browser-posture-fixture.js) بنية الحقول. يقبل GET /api/browser-posture المسؤول والمحلل كاملَي النطاق. تستبعد نتيجة الرصد القديمة من التأكيد الحالي، ويخفي إلغاء المصدر صفوفه الحالية. الوثائق المرجعية: [Network Protection](https://learn.microsoft.com/en-us/defender-endpoint/network-protection)، [سياسة الإضافات في Edge](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-policies/extensionsettings)، و[قيود التنزيل](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-browser-policies/downloadrestrictions).

اجتاز المصدر 27862ad تشغيل CI رقم 47094981339 على المنصات الثلاث وChromium باللغتين. نجح 240/240 فحص تشغيل على كل منصة. الدليل artifacts/cg202-ci-evidence.json. يبقى التحقق الخارجي مفتوحًا حتى يصل تصدير مخول لإعدادات المتصفح الفعلية، ووضع حماية الشبكة، وتغطية رصد واجهات الإدارة، ودليل مراجعة معزولة إن وُجدت إشارة. تحفظ الملفات الفعلية في مساحة مختبر خاصة. يدوّن الفرع المراجع والبصمات المسموح بمشاركتها فقط.
