# CG-187 — Secure Boot / TPM / BitLocker Baseline (تنفيذ جزئي؛ اعتماد غير مكتمل)

## ما نُفذ
- Secure Boot من Confirm-SecureBootUEFI، TPM من Get-Tpm وWin32_Tpm (حضور، جاهزية، تفعيل، الإصدار 1.2/2.0). عدم إمكان الوصول لا يعني متوقفًا.
- قرص النظام فقط من Win32_EncryptableVolume عبر GetProtectionStatus/GetConversionStatus وGetKeyProtectors. تحفظ النسبة، حالة التحويل والحماية، وعدد واقيات الاسترداد الرقمية والخارجية فقط. لا طلب كلمة الاسترداد أو المفتاح الخارجي، لا معرفات واقيات، لا أسرار TPM. تشفير كامل مع حماية متوقفة لا يُعرض كحماية نشطة. واقي محلي لا يثبت حفظ الاسترداد المؤسسي.
- API وشاشة ثنائية اللغة ودليل زمني، اقتراح تغيير Secure Boot أو TPM أو BitLocker يتطلب إجراء استعادة موثقًا، اختبار استعادة، خطة تراجع، تفويضًا، وعدد واقيات ومرجع escrow عند قرص مشفر. يمنع الاقتراح أثناء تحويل التشفير. سجل SQLite ومراجعة مسؤول مستقل مع MFA حديث، ورفض المراجعة الذاتية أو تغير الدليل. المراجع نصية مقيدة، يرفض نمط مفتاح BitLocker (48 رقمًا أو مجموعات)؛ لا تطبيق ولا تحقق مستقل في escrow بمجرد مرجع.
- استكمال عرض CG-186 بقيود Windows Enterprise/Education، Pro، إصدارات Server، Hyper-V Generation 2 وIOMMU، TPM الموصى به؛ لا استنتاج ترخيص من SKU.

## التحقق
- أربعة اختبارات CG-187 ناجحة: فصل التشفير والحماية، غياب ومفاتيح الاسترداد، ضوابط المراجع والتغيير، SQLite ومراجعة مستقلة، وقراءة الكود دون أوامر جلب المفتاح أو تعديل السياسات. التحقق الشامل المحلي مرتين: 594 اختبارًا، 593 ناجحًا وواحد خاص بـWindows متخطى، بلا فشل. فحص التشغيل 219/219 ناجح. CI 46612624987 ناجح على Windows وLinux وmacOS وChromium. Windows الفعلي: Secure Boot متوقف، TPM غير موجود، قرص النظام مفكوك التشفير بالكامل والحماية متوقفة، صفر واقيات استرداد؛ لا جمع لمفاتيح. الدليل artifacts/cg187-local-evidence.json وartifacts/cg187-ci-evidence.json.

## مراجع رسمية
- https://learn.microsoft.com/en-us/windows/win32/secprov/getkeyprotectors-win32-encryptablevolume
- https://learn.microsoft.com/en-us/windows/win32/secprov/getkeyprotectortype-win32-encryptablevolume
- https://learn.microsoft.com/en-us/powershell/module/bitlocker/get-bitlockervolume
- https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/recovery-overview

## مانع الاعتماد
بيئة مرخصة ومصرح بها تثبت قرصًا مشفرًا وبيانات recovery escrow واختبار استعادة آمن. لا تغيير إقلاع أو TPM أو تشفير إنتاجي. التالي CG-188 بعد نقطة التحقق.
