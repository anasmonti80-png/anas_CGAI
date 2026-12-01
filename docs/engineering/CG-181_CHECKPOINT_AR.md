# CG-181 — نقطة استئناف قيد التحقق (غير معتمدة)

**آخر متطلب معتمد: CG-180. لا يبدأ CG-182.**

## ما نُفذ
- جمع حالة Defender الفعلية للقراءة فقط: خدمات AV، وضع التشغيل، الحماية الفورية، عمر التواقيع، إعداد MAPS؛ SENSE وOnboardingState المحليان؛ ملفات الجدار الثلاثة من ActiveStore؛ إعدادات Exploit Protection الستة.
- تطبيع مقيد للبيانات في `lib/windows-protection.js`؛ عرض أحدث تقرير لكل جهاز Windows مع مصدر ووقت الدليل وحدثه عبر `GET /api/windows-protection`. الجهاز بلا تقرير أو بتقرير قديم لا يثبت اختراقًا. وجود منتج لا يثبت تفعيل الحماية.
- شاشة ثنائية اللغة في المصادر مع صفحات وروابط للأدلة. إعداد MAPS ليس دليل اتصال بالخدمة؛ الحساس المحلي ليس دليل سلامة بوابة EDR؛ حالة الإعداد لا تثبت صد الهجمات.

## نتائج الاختبار
- Linux: 563/563 اختبارات ناجحة، منها 3 جديدة لـ CG-181 (حالات تشغيل/إيقاف/مجهول/قديم، التحقق من المدخلات، الربط بالحدث والتصفح). بيانات الاختبارات اصطناعية مصنفة.
- أضيف فحص أدلة جهاز Windows الحقيقي في GitHub Actions، وفحص Chromium لشاشة عربية وإنجليزية باستخدام سجلات اختبار اصطناعية. النتائج الفعلية **قيد الانتظار**.
- لا يوجد دليل على اتصال Cloud Protection أو سلامة جهاز مُسجّل في MDE داخل بوابة مرخصة. يلزم مختبر مُصرح ومُسجّل لذلك؛ لا تُجرى إجراءات على الإنتاج.

## معايير الاستكمال
1. مراجعة نتائج CI على Windows وChromium وفحص القيم الفعلية وتصحيح أي خطأ.
2. تحقق من جهاز مختبر Windows مسجل ومصرح في Microsoft Defender for Endpoint ومن اتصال الحماية السحابية؛ لا ادعاء صحة البوابة دون دليل.
3. إعادة الاختبارات الشاملة وتوثيق أدلة القبول؛ لا تغيير سجل القبول ولا بدء CG-182 قبل ذلك.

## المراجع الرسمية
- https://learn.microsoft.com/en-us/powershell/module/defender/get-mpcomputerstatus
- https://learn.microsoft.com/en-us/powershell/module/processmitigations/get-processmitigation
- https://learn.microsoft.com/en-us/powershell/module/netsecurity/get-netfirewallprofile
- https://learn.microsoft.com/en-us/windows/client-management/mdm/windowsadvancedthreatprotection-csp

