# CG-181 — نقطة استئناف قيد التحقق (غير معتمدة)

**آخر متطلب معتمد بالتسلسل هو CG-180. وفق أحدث توجيه للمالك، تُستأنف المتابعة بعد قبول CG-181 كاملًا.**

## إعادة التحقق على Windows بتاريخ 2026-12-12

نجح تشغيل الجامع الحقيقي وقراءة تقريره داخل CyberGuard عبر مخزن اختبار معزول. ظهر أن مكافحة الفيروسات والحماية الفورية مفعّلتان وأن التواقيع حديثة وأن ملفات جدار الحماية الثلاثة مفعّلة. كان MAPS مهيأً، وعاد اختبار الاتصال بفشل من جلسة غير مرتفعة الصلاحيات. توصي وثائق Microsoft بإجراء الاختبار من جلسة مسؤول.

كانت خدمة حساس MDE متوقفة، ولم ينتج الجامع بصمة ربط Entra، ولم تُتح نتيجة مطابقة من بوابة MDE. نجحت الاختبارات المركزة العشرة. يبقى القبول مشروطًا بتقرير جهاز مختبر منضم ومُسجّل وحساس نشط، وفحص اتصال ناجح من جلسة مسؤول، وتصدير حديث ومطابق من Defender Machines. [دليل Microsoft للتحقق من الاتصال السحابي](https://learn.microsoft.com/en-us/defender-endpoint/configure-network-connections-microsoft-defender-antivirus)

## ما نُفذ
- جمع حالة Defender الفعلية للقراءة فقط: خدمات AV، وضع التشغيل، الحماية الفورية، عمر التواقيع، إعداد MAPS، واختبار الاتصال الاختياري الرسمي `-ValidateCloudConnectivity` عبر MpCmdRun فقط عند تفعيله صراحة؛ SENSE وOnboardingState المحليان؛ ملفات الجدار الثلاثة من ActiveStore؛ إعدادات Exploit Protection الستة.
- تطبيع مقيد للبيانات في `lib/windows-protection.js`؛ عرض أحدث تقرير لكل جهاز Windows مع مصدر ووقت الدليل وحدثه عبر `GET /api/windows-protection`. الجهاز بلا تقرير أو بتقرير قديم لا يثبت اختراقًا. وجود منتج لا يثبت تفعيل الحماية.
- شاشة ثنائية اللغة في المصادر مع صفحات وروابط للأدلة. إعداد MAPS ليس دليل اتصال بالخدمة؛ الحساس المحلي ليس دليل سلامة بوابة EDR؛ حالة الإعداد لا تثبت صد الهجمات.

## مسار دليل MDE الإضافي (2026-12-01)
- في Windows مُصرح به، أضيف الخيار `-CollectMdeBinding`: يقرأ `dsregcmd /status` بمهلة 20 ثانية؛ لا يصدّر معرّف Entra الخام أو بيانات المستخدم/الـtenant. يحفظ فقط SHA-256 مفصول النطاق لمعرف الجهاز، عند Entra join مثبت.
- المسؤول المخول يمكنه تصدير نتيجة GET Machines API للقراءة فقط (Machine.Read/All بحسب التفويض) من tenant المختبر، دون مشاركة توكن أو نسخ المخرجات الخام في GitHub. سجل وقت الاسترجاع UTC عند الحصول على الملف. يجب أن تكون النتيجة صفحة مكتملة، ويفضل تصدير الجهاز المعني عن طريق مرشح Entra ID المصرح به.
- قبل أول ingest، استخدم تقريرًا جديدًا من الوكيل:

```powershell
./scripts/agent/CyberGuard-Agent.ps1 -OutputPath '<PRIVATE_DIR>/agent.json' -EnrolledBy 'authorized-lab' -CollectMdeBinding -ValidateCloudConnectivity
node scripts/import-mde-health.js '<PRIVATE_DIR>/agent.json' '<PRIVATE_DIR>/mde-machines.json' '<ACTUAL_EXPORT_TIME_UTC>' '<PRIVATE_DIR>/enriched.json'
```

لا ترفع هذه الملفات الخاصة إلى المستودع العام. الاستيراد المحلي يتطلب تطابق SHA-256 لمعرف Entra فريدًا، ولا يستخدم اسم الجهاز/IP للمطابقة؛ يرفض التكرار والصفحات الناقصة والمدخلات غير المعروفة. لا يتصل بالبوابة ولا يثبت أصالة الملف استقلاليًا. يربط حالة HealthStatus/onboarding وآخر ظهور (حد حداثة محلي 24 ساعة) بمصدر الدليل الموجود؛ يحتفظ ببصمات فقط. تقرير بوابة نشط + حساس محلي يعمل ≠ إثبات المنع. إذا كان الجهاز أو البوابة قديمين فلا يصير المركب إيجابيًا.
- اختبارات الوحدة والCLI والتكامل الثمانية لـCG-181 نجحت ببيانات اختبار اصطناعية صريحة؛ نجح التحقق الشامل المحلي مرتين (568/568 بلا فشل)، ثم [تشغيل CI رقم 46604155213](https://github.com/anasmonti80-png/anas_CGAI/actions/runs/46604155213) على المصدر a8c55eeb9cff132b6f7a0c456b8e804d68c54ec6: Ubuntu 568/568، Windows وmacOS 567 ناجحة وواحدة متجاوزة بيئيًا في كل منهما؛ الوظائف الثلاث ناجحة بلا فشل. Chromium الحقيقي اجتاز العرض الثنائي وربط سجل البوابة الاصطناعي بلا أخطاء صفحة. شغّل Windows الجامع الحقيقي مع خيار CollectMdeBinding، وأعاد MAPS=0 وSENSE متوقف وPortal not-verified. الأدلة: artifacts/cg181-mde-import-ci-evidence.json. لا يوجد tenant MDE مفوض متصل بهذه البيئة؛ يلزم جهاز Windows مختبري مُسجّل في Entra وMDE مع نتيجة API مطابقة وفريدة. الأجهزة التي لا تحمل aadDeviceId لا تُربط بالاسم أو IP.
- مرجع Microsoft: https://learn.microsoft.com/en-us/defender-endpoint/api/get-machines ؛ https://learn.microsoft.com/en-us/defender-endpoint/api/machine ؛ https://learn.microsoft.com/en-us/entra/identity/devices/troubleshoot-device-dsregcmd.

## نتائج الاختبار السابقة
- Linux قبل اختبار السحابة: 563/563 اختبارات ناجحة، منها 3 جديدة لـ CG-181 (حالات تشغيل/إيقاف/مجهول/قديم، التحقق من المدخلات، الربط بالحدث والتصفح). بيانات الاختبارات اصطناعية مصنفة.
- أضيف فحص أدلة جهاز Windows الحقيقي في GitHub Actions، وفحص Chromium لشاشة عربية وإنجليزية باستخدام سجلات اختبار اصطناعية. التشغيل 46550281305: Windows وUbuntu وmacOS ناجحة، بما في ذلك Chromium الحقيقي. [التشغيل](https://github.com/anasmonti80-png/anas_CGAI/actions/runs/46550281305)؛ [Windows job](https://github.com/anasmonti80-png/anas_CGAI/actions/runs/46550281305/job/142311528895). تم التحقق مجددًا بعد إضافة اختبار MAPS الاختياري، في [التشغيل الثاني](https://github.com/anasmonti80-png/anas_CGAI/actions/runs/46550865045) على المصدر `2d23bfaaeaf1abac576beadcc0ef7cb05241b960`: كل الوظائف ناجحة. Linux 564/564؛ Windows وmacOS 563 ناجحة و1 متجاوزة بسبب البيئة في كل منهما؛ صفر فشل. Chromium الحقيقي اجتاز الشاشة وربط الدليل واللغة، بلا أخطاء صفحة. نتائج Windows الثانية أكدت الحالة المعطلة السابقة (MAPS=0، تشخيص الاتصال unavailable، SENSE متوقف). دليل مقروء آليًا: `artifacts/cg181-ci-evidence.json`.
- بيانات Windows الفعلية: AV في Normal ومفعّل، الحماية الفورية متوقفة، التواقيع عمرها 0 يوم، MAPS=0 (معطل)، SENSE متوقف وOnboardingState غير معلوم؛ ملفات Domain وPrivate وPublic مفعّلة؛ إعدادات الاستغلال الستة NotSet (افتراضية غير مثبتة). هذه حالة جهاز CI فقط، ولا تعني اختراقًا.
- بعد إضافة تشخيص اتصال MAPS: Linux 564/564 ناجحة، منها 4 اختبارات CG-181.
- لا يوجد بعد دليل على نجاح اتصال Cloud Protection أو سلامة جهاز مُسجّل في MDE داخل بوابة مرخصة. يلزم مختبر مُصرح ومُسجّل لذلك؛ لا تُجرى إجراءات على الإنتاج.

## تصحيح وقت التحقق (2026-12-11)

يستخدم فحص وقت تصدير MDE مرجع الساعة نفسه الذي يستخدمه تقرير Windows. نجح اختبار قبول الوقت المطابق ورفض وقت يتجاوز هامش السماح بعد تغيير سطر التحقق. نجحت الاختبارات المركزة التسعة والتحقق الشامل محليًا: 685 ناجحًا، صفر فشل، وتخطّي اختبار Linux فقط. نجح الاختبار الجديد أيضًا على Windows وUbuntu وmacOS في [تشغيل GitHub Actions رقم 48808982428](https://github.com/anasmonti80-png/anas_CGAI/actions/runs/48808982428) للمصدر 4fcfe8e. نجحت 245 من 245 خطوة تشغيل لكل منصة، دون فشل في حزم الاختبار. ما زال التحقق المختبري الإيجابي مطلوبًا.

## معايير الاستكمال
1. **مكتمل:** تشغيل CI الثاني بعد إضافة تشخيص الاتصال الاختياري؛ جميع الوظائف نجحت.
2. **مانع حالي:** تحقق إيجابي من جهاز مختبر Windows مصرح ومُسجّل في Microsoft Defender for Endpoint، وحساسه فعال، والحماية الفورية والسحابية مفعلة. أعد تشغيل الجامع بالمعامل `-ValidateCloudConnectivity` واجمع دليل حالة الحساس من بوابة MDE بطريقة مصرح بها دون حفظ توكن أو بيانات خاصة في GitHub؛ لا ادعاء صحة البوابة دون دليل.
3. بعد إتاحة المختبر: إعادة الاختبارات الشاملة وتوثيق أدلة القبول؛ لا تغيير سجل القبول قبل ذلك؛ تنفيذ البنود التالية منفصل عن اعتماد CG-181.

## المراجع الرسمية
- https://learn.microsoft.com/en-us/defender-endpoint/configure-network-connections-microsoft-defender-antivirus
- https://learn.microsoft.com/en-us/powershell/module/defender/get-mpcomputerstatus
- https://learn.microsoft.com/en-us/powershell/module/processmitigations/get-processmitigation
- https://learn.microsoft.com/en-us/powershell/module/netsecurity/get-netfirewallprofile
- https://learn.microsoft.com/en-us/windows/client-management/mdm/windowsadvancedthreatprotection-csp

