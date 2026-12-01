# CG-181 — نقطة استئناف قيد التحقق (غير معتمدة)

**آخر متطلب معتمد: CG-180. لا يبدأ CG-182.**

## ما نُفذ
- جمع حالة Defender الفعلية للقراءة فقط: خدمات AV، وضع التشغيل، الحماية الفورية، عمر التواقيع، إعداد MAPS، واختبار الاتصال الاختياري الرسمي `-ValidateCloudConnectivity` عبر MpCmdRun فقط عند تفعيله صراحة؛ SENSE وOnboardingState المحليان؛ ملفات الجدار الثلاثة من ActiveStore؛ إعدادات Exploit Protection الستة.
- تطبيع مقيد للبيانات في `lib/windows-protection.js`؛ عرض أحدث تقرير لكل جهاز Windows مع مصدر ووقت الدليل وحدثه عبر `GET /api/windows-protection`. الجهاز بلا تقرير أو بتقرير قديم لا يثبت اختراقًا. وجود منتج لا يثبت تفعيل الحماية.
- شاشة ثنائية اللغة في المصادر مع صفحات وروابط للأدلة. إعداد MAPS ليس دليل اتصال بالخدمة؛ الحساس المحلي ليس دليل سلامة بوابة EDR؛ حالة الإعداد لا تثبت صد الهجمات.

## نتائج الاختبار
- Linux قبل اختبار السحابة: 563/563 اختبارات ناجحة، منها 3 جديدة لـ CG-181 (حالات تشغيل/إيقاف/مجهول/قديم، التحقق من المدخلات، الربط بالحدث والتصفح). بيانات الاختبارات اصطناعية مصنفة.
- أضيف فحص أدلة جهاز Windows الحقيقي في GitHub Actions، وفحص Chromium لشاشة عربية وإنجليزية باستخدام سجلات اختبار اصطناعية. التشغيل 46550281305: Windows وUbuntu وmacOS ناجحة، بما في ذلك Chromium الحقيقي. [التشغيل](https://github.com/anasmonti80-png/anas_CGAI/actions/runs/46550281305)؛ [Windows job](https://github.com/anasmonti80-png/anas_CGAI/actions/runs/46550281305/job/142311528895). التغيير الإضافي لاختبار اتصال MAPS سيخضع لتشغيل جديد.
- بيانات Windows الفعلية: AV في Normal ومفعّل، الحماية الفورية متوقفة، التواقيع عمرها 0 يوم، MAPS=0 (معطل)، SENSE متوقف وOnboardingState غير معلوم؛ ملفات Domain وPrivate وPublic مفعّلة؛ إعدادات الاستغلال الستة NotSet (افتراضية غير مثبتة). هذه حالة جهاز CI فقط، ولا تعني اختراقًا.
- بعد إضافة تشخيص اتصال MAPS: Linux 564/564 ناجحة، منها 4 اختبارات CG-181.
- لا يوجد بعد دليل على نجاح اتصال Cloud Protection أو سلامة جهاز مُسجّل في MDE داخل بوابة مرخصة. يلزم مختبر مُصرح ومُسجّل لذلك؛ لا تُجرى إجراءات على الإنتاج.

## معايير الاستكمال
1. مراجعة تشغيل CI الثاني بعد إضافة تشخيص الاتصال الاختياري، وإعادة الاختبارات عند ظهور خطأ.
2. تحقق من جهاز مختبر Windows مسجل ومصرح في Microsoft Defender for Endpoint ومن اتصال الحماية السحابية؛ لا ادعاء صحة البوابة دون دليل.
3. إعادة الاختبارات الشاملة وتوثيق أدلة القبول؛ لا تغيير سجل القبول ولا بدء CG-182 قبل ذلك.

## المراجع الرسمية
- https://learn.microsoft.com/en-us/defender-endpoint/configure-network-connections-microsoft-defender-antivirus
- https://learn.microsoft.com/en-us/powershell/module/defender/get-mpcomputerstatus
- https://learn.microsoft.com/en-us/powershell/module/processmitigations/get-processmitigation
- https://learn.microsoft.com/en-us/powershell/module/netsecurity/get-netfirewallprofile
- https://learn.microsoft.com/en-us/windows/client-management/mdm/windowsadvancedthreatprotection-csp

