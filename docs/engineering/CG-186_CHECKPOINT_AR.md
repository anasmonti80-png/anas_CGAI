# CG-186 — Credential Guard and Secret Isolation (معتمد ضمن نطاق فحص الحالة للقراءة فقط)

## ما نُفذ
- جمع Windows للقراءة فقط من Win32_DeviceGuard: VBS Off/Configured-not-running/Running، وCredential Guard مهيأ/يعمل من قوائم الخدمات المهيأة والعاملة؛ التعارض أو الغياب أو القدم لا يُترجم إلى حماية. بيانات Hypervisor وSecure Boot ودليل Memory Integrity؛ Confirm-SecureBootUEFI دون تعديل.
- إصدار Windows الفعلي، رقم البناء، SKU، ودور الجهاز في النطاق من CIM. لا افتراض للترخيص من مجرد وجود WMI أو الدعم؛ الترخيص يحتاج مراجعة. قيد Domain Controller (لا يوصى)، Exchange (غير مدعوم)، وتوافق البرامج قبل التهيئة.
- عقد البيانات وAPI موجود وقابل لإدخال تقرير الوكيل، شاشة ثنائية اللغة مع الأدلة. يوضح أن الحماية عند التشغيل لعناصر محددة من أسرار النطاق مثل NTLM وKerberos TGT، ولا تشمل Kerberos service tickets أو SAM المحلي أو AD database أو بيانات اعتماد خارج Windows، ولا تمنع جميع إساءات الهوية. لا استخراج أسرار ولا تغيير سياسة.

## التحقق
- ثلاثة اختبارات مخصصة ناجحة: فصل الإعداد عن التشغيل/الأدلة المتعارضة أو القديمة؛ حدود الحماية ودعم الأجهزة؛ مسار SQLite الفعلي بمعطيات اصطناعية واضحة. التحقق الشامل المحلي مرتين: 590 اختبارًا، 589 ناجحًا وواحد مخصص لـWindows متخطى، بلا فشل؛ اختبار التشغيل 218/218. CI 46611512654 نجح على المنصات الثلاث وChromium بلا أخطاء. Windows Server 2025 Datacenter الفعلي: VBS يعمل، Credential Guard غير مهيأ ولا يعمل؛ Hypervisor مدعوم بحسب WMI، Secure Boot غير مفعّل، Memory Integrity لا يعمل، الترخيص غير مثبت. الأدلة artifacts/cg186-local-evidence.json وartifacts/cg186-ci-evidence.json. أضيفت قيود إصدار وترخيص العميل Enterprise/Education/Pro وHyper-V Generation 2/IOMMU بالتفصيل في CG-187؛ نجح فحص Chromium لهذا التوسيع في CI 46612624987 على الفرع نفسه، مع نجاح المنصات الثلاث.

## المراجع الرسمية
- https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/
- https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-how-it-works
- https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity

## بوابة الاعتماد
اكتمل فحص جامع Windows الفعلي وعرض Chromium وربط الأدلة بالأوضاع؛ النتيجة السلبية الفعلية صحيحة لنطاق الفحص المطلوب. غياب ترخيص أو تمكين حقيقي لا يُزعم إثباته. لا اختبار سرقة بيانات اعتماد أو تطبيق سياسة إنتاجية. التالي CG-187 بعد رفع نقطة التحقق.
