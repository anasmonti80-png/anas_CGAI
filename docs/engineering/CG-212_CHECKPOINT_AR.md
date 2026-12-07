# CG-212 — خطوط أساس AWS Security Hub والتغطية والكلفة

يبني على CG-155 (اكتمال حسابات ومناطق AWS: Security Hub CSPM وConfig وGuardDuty وCloudTrail لكل منطقة مفعّلة) ويضيف:

- **حماية أحمال S3 وEKS وRDS:** من `aws guardduty get-detector` لكل حساب ومنطقة (الميزات S3_DATA_EVENTS وEKS_AUDIT_LOGS وRDS_LOGIN_EVENTS). إذا كان GuardDuty غير مفعّل تظهر "GuardDuty غير مفعّل"، وإذا لم يصدّر الملف تظهر "غير مبلغ"، ولا تُحسب أي منهما تغطية.
- **نسبة تغطية واقعية:** كل فحص في كل منطقة مفعّلة خانة. المعطل والمرفوض وغير المبلغ عنه غير مغطى. تظهر نسبتان: من الحسابات المقيّمة، ومن كل الحسابات حيث تُحسب الحسابات غير المقيّمة صفرًا. ويظهر عدد الفحوص بلا بيانات.
- **كلفة الخدمات:** من `aws ce get-cost-and-usage` مجمعة حسب SERVICE لحساب الإدارة، لخدمات Security Hub وGuardDuty وCloudTrail وConfig. غياب سطر الفاتورة يظهر "غير معروف" لا صفرًا، وإنفاق صفر لا يثبت التفعيل. ترفض العملات المختلطة.

```
node scripts/aws-region-completeness.js --organization-ref <ref> --authorization-ref <ref> --regions <id>=regions.json \
  --guardduty <id>:<region>=get-detector.json --costs cost-and-usage.json --output regions.json
```

اكتمال CG-155 لم يتغير. كل المدخلات تصديرات قراءة فقط؛ لا يفعّل النظام أي خدمة.

نجح محليًا على Linux وNode 24.22.3 اختباران جديدان، وفحص التشغيل 250/250، وفحص Chromium لنسبة التغطية والكلفة. ينتظر التحقق على GitHub. يتطلب القبول الخارجي تصديرات حقيقية من منظمة مخولة.

مرجع: https://docs.aws.amazon.com/guardduty/latest/APIReference/API_GetDetector.html ؛ https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_GetCostAndUsage.html
