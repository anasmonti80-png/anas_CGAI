# CG-185 — Vulnerable Driver and Application Control (تنفيذ جزئي؛ اعتماد غير مكتمل)

## ما نُفذ
- جامع Windows للقراءة فقط: Win32_DeviceGuard لوضع Kernel وUser Code Integrity (Off/Audit/Enforced/Unknown) وحالة Memory Integrity؛ قراءة علم إعداد قائمة التعريفات الضعيفة إن وجد دون اعتباره إثبات منع. CiTool -lp -json عند توفره، معرفات سياسات GUID وحالات فقط، دون أسماء أو مسارات.
- سجلات Code Integrity 3076 Audit و3077 Block و3099 تحميل سياسة، وعينة MSI 11707 لنجاح التثبيت في نافذة 7 أيام، أقصى 2000. لا إسناد لمنع تعريف معين من أحداث مجمعة. MSI لا يثبت أن التثبيت غير مصرح. أدلة change.sensitive للبرامج المضافة بلا مرجع تفويض تُربط كمرشحات مراجعة على الأصل نفسه دون ادعاء اكتمال الرصد.
- عقد API وقاعدة SQLite وشاشة ثنائية اللغة، مقترح Audit قبل Enforced للنطاق المحدد (Kernel أو User)، دون تخفيض نطاق مفروض. تجربة ≤50، مرجع سياسة، توافق، مراجعة التطبيقات القديمة، خطة تراجع وتفويض. Enforced يتطلب 7 أيام Audit مكتملة حديثة ومراجعة الأدلة. مسؤول ثان ومصادقة MFA حديثة؛ رفض الموافقة الذاتية وتغيّر الأدلة. لا إرسال أوامر ولا تطبيق؛ التفويض المؤسسي التنفيذي منفصل.

## التحقق
- أربعة اختبارات محلية مخصصة ناجحة (عقد البيانات، بوابات السياسة، SQLite والمراجعة، أمر القراءة). اختبار Windows الفعلي مسجل ومشروط بالمنصة. التحقق الشامل المحلي مرتين: 587 اختبارًا، 586 ناجحًا وواحد متخطى لأنه Windows فقط، بلا فشل. فحص التشغيل 218/218 ناجح. CI 46610632847 نجح على المنصات الثلاث وChromium. Windows الفعلي: Kernel Enforced، User Off، Memory Integrity لا يعمل، علم blocklist مهيأ، 4 سياسات، نافذة مكتملة بصفر Audit وصفر Block وثلاث سجلات تحميل سياسة وصفر MSI؛ ليس دليلًا على منع تعريف ضعيف. Windows وUbuntu 586 نجاحًا واختبار منصة متخطى؛ macOS 585 نجاحًا واختباران خاصان بالمنصة متخطيان. الأدلة artifacts/cg185-local-evidence.json وartifacts/cg185-ci-evidence.json.

## المراجع الرسمية
- https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity
- https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/operations/event-id-explanations
- https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules
- https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/operations/citool-commands

## مانع الاعتماد
مختبر Windows معتمد بسياسة App Control وتجربة ممثلة لبرامج المؤسسة القديمة واختبار توافق وتراجع ونتيجة حظر مثبتة؛ تكامل إدارة سياسة مصرح مستقل. لا يتم تحميل تعريف ضعيف أو تثبيت برنامج أو تغيير سياسة في الإنتاج. التالي CG-186 عند استكمال المتاح لـCG-185.
