# CG-211 — موصل Prowler لوضع السحابة

محوّل غير متصل يحوّل تقرير Prowler OSS بصيغة JSON-OCSF (مصفوفة Detection Finding، class_uid 2004) إلى أحداث cloud.finding تظهر في وضع السحابة تحت المنتج "Prowler OSS".

```
node scripts/prowler-to-telemetry.js --input prowler-output.ocsf.json --declaration scan-declaration.json --output out.json
```

## حدود الدعم المعلنة
- الدعم مثبت على Prowler الإصدار الرئيسي 5 ومزودي AWS وAzure وGCP فقط. أي إصدار أو مزود آخر (منها Kubernetes) يُرفض بدل افتراض أنه يعمل.
- إصدار التقرير يجب أن يطابق الإصدار المعلن في التصريح.

## مفاتيح القراءة المؤقتة وعزل الـTenant
- التصريح يذكر المزود والحساب الواحد وإصدار Prowler ونافذة الاعتماد: نوع "temporary" فقط، أسماء سياسات قراءة فقط معروفة (مثل SecurityAudit وViewOnlyAccess، Reader وSecurity Reader، roles/viewer وroles/iam.securityReviewer)، ومدة لا تتجاوز 12 ساعة، والفحص داخل النافذة.
- لا يحمل التصريح أي مفتاح أو توكن؛ يُرفض إذا ظهر فيه ما يشبه مفتاح AWS أو كلمة سر.
- نتيجة واحدة من حساب آخر ترفض التقرير كله ولا يُكتب أي ملف.
- لا يتصل المحوّل بأي API سحابي.

## التحقق
نجحت محليًا على Linux وNode 24.22.3 أربعة اختبارات CG-211 (منها تشغيل CLI وإدخال SQLite)، وفحص التشغيل 249/249، وفحص Chromium لظهور Prowler OSS في عرض السحابة. ينتظر التحقق على GitHub. يتطلب القبول الخارجي فحص Prowler 5 حقيقيًا لحساب مختبر بدور قراءة مؤقت.

مرجع: https://docs.prowler.com/user-guide/cli/tutorials/reporting ؛ https://github.com/prowler-cloud/prowler
