# CG-220 — تحقق التحديث الموقّع والرجوع

يربط بيان التحديث الموقّع بقناة Stable أو Canary، ونوع المكوّن، والرقم التسلسلي، وبصمتي الحزمة وإفادة البناء. يتحقق أمر المعاينة من ملفات محلية باستخدام المفتاح العام المثبّت وخانة الحالة الحالية التي يوفرها المشغّل من سجل موثوق.

`node scripts/release-sign.js sign-update --private <external-ed25519.pem> --metadata <manifest.json> --output <new-envelope.json>`

`node scripts/update-preflight.js <envelope.json> <pinned-public-key.pem> <artifact> <attestation> <trusted-installation.json>`

الحقول الموقعة هي `schema` بقيمة `cg.update-channel/1`، و`channel` بقيمة `stable` أو `canary`، و`component` بقيمة `app` أو `agent` أو `detection-rules`، و`sequence`، و`artifact_sha256`، و`attestation_sha256`، و`rollback_from_sha256`. يترك التحديث العادي الحقل الأخير `null`. لتأكيد الرجوع يُوقع بيان جديد للحزمة السابقة، ويذكر بصمة الحزمة الحالية التي يسمح بالرجوع منها. يجب أيضًا أن تطابق الحزمة السابقة السجل المحلي الموثوق.

اختُبرت أوامر التوقيع والتحقق بملفات ومفاتيح اختبار محلية، وفشل التحقق عند تغيير الحزمة أو القناة أو الرقم الموقّع. يُراجع المشغّل صلاحية إفادة البناء من مصدرها؛ يتحقق الأمر من بصمتها الموقعة. تثبيت الحزم، اختبار الرجوع على الوكلاء الفعليين، والتحقق من جهة إصدار الإفادات تظل مراحل منفصلة.
