# CG-186 — Credential Guard and Secret Isolation (تنفيذ جزئي؛ اعتماد قيد التحقق)

## ما نُفذ
- جمع Windows للقراءة فقط من Win32_DeviceGuard: VBS Off/Configured-not-running/Running، وCredential Guard مهيأ/يعمل من قوائم الخدمات المهيأة والعاملة؛ التعارض أو الغياب أو القدم لا يُترجم إلى حماية. بيانات Hypervisor وSecure Boot ودليل Memory Integrity؛ Confirm-SecureBootUEFI دون تعديل.
- إصدار Windows الفعلي، رقم البناء، SKU، ودور الجهاز في النطاق من CIM. لا افتراض للترخيص من مجرد وجود WMI أو الدعم؛ الترخيص يحتاج مراجعة. قيد Domain Controller (لا يوصى)، Exchange (غير مدعوم)، وتوافق البرامج قبل التهيئة.
- عقد البيانات وAPI موجود وقابل لإدخال تقرير الوكيل، شاشة ثنائية اللغة مع الأدلة. يوضح أن الحماية عند التشغيل لعناصر محددة من أسرار النطاق مثل NTLM وKerberos TGT، ولا تشمل Kerberos service tickets أو SAM المحلي أو AD database أو بيانات اعتماد خارج Windows، ولا تمنع جميع إساءات الهوية. لا استخراج أسرار ولا تغيير سياسة.

## التحقق
- ثلاثة اختبارات مخصصة ناجحة: فصل الإعداد عن التشغيل/الأدلة المتعارضة أو القديمة؛ حدود الحماية ودعم الأجهزة؛ مسار SQLite الفعلي بمعطيات اصطناعية واضحة. التحقق الشامل المحلي مرتين: 590 اختبارًا، 589 ناجحًا وواحد مخصص لـWindows متخطى، بلا فشل؛ اختبار التشغيل 218/218. CI الفعلي قيد الانتظار. الدليل artifacts/cg186-local-evidence.json.

## المراجع الرسمية
- https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/
- https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-how-it-works
- https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity

## بوابة الاعتماد
يتطلب إكمال التحقق من جامع Windows الفعلي، وعرض Chromium وربط الأدلة والأوضاع بشكل صحيح؛ غياب ترخيص أو تمكين حقيقي لا يُزعم إثباته. لا اختبار سرقة بيانات اعتماد أو تطبيق سياسة إنتاجية. التالي CG-187 بعد رفع نقطة التحقق.
