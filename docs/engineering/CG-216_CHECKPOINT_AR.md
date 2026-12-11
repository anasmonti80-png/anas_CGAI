# CG-216 — مراجعة ميزانية الجمع السحابي

ألصق خطة JSON في قسم ميزانية الجمع السحابي، أو أرسلها إلى `POST /api/cloud-collection-budget` بجلسة مسؤول أو محلل كامل النطاق. تحدد الخطة المصدر وكل زوج من حساب أو مشروع ومنطقة، وعدد الطلبات في كل سحب بما فيه الصفحات والمحاولات، والحصة المتاحة بعد استخدام الأحمال الأخرى. عند تعدد المناطق في الحساب نفسه، أدرج `available_shared_requests_per_minute` متطابقًا في صفوفه.

يحسب CyberGuard الطلبات على أساس شهر من 30 يومًا، ويقدّر التخزين الخام وفق مدة الاحتفاظ، ويجمع التكلفة قبل الإعفاءات من الأسعار المدخلة بالعملة نفسها. يتحقق من مدة اعتماد القراءة المؤقت المعلنة. الفاتورة الفعلية واستخدام الحصة وسياسة الاعتماد تحتاج أدلة من المزوّد. يعيد التقدير قرار المراجعة للمالك من دون إطلاق عملية جمع.

```json
{
  "source": "aws-cloudtrail-data",
  "currency": "USD",
  "monthly_limit": 100,
  "storage_limit_gib": 10,
  "poll_seconds": 300,
  "requests_per_poll": 3,
  "retention_days": 30,
  "credential_mode": "temporary-read-only",
  "max_session_seconds": 3600,
  "scopes": [{
    "account_ref": "000000000016",
    "region": "us-east-1",
    "available_requests_per_minute": 10,
    "events_per_day": 10000,
    "avg_event_bytes": 1000,
    "prices": {"ingest": 0.1, "storage": 0.03, "api": 0.01, "egress": 0.09}
  }]
}
```

القيم أعلاه مثال اصطناعي. اختُبر رفض تجاوز الميزانية، والحصة الفردية والمشتركة، والنطاق العام أو المكرر، والأسعار الناقصة. إرسال الخطة وعرض الحجب اختُبرا في Chromium بالعربية والإنجليزية.

[نطاق حصص Google Cloud](https://docs.cloud.google.com/docs/quotas/overview)
