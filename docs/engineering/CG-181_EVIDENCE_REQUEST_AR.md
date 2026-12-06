# CG-181 — قائمة الأدلة المطلوبة من المالك

قرار المالك في 2026-12-06: الالتزام بالقبول التسلسلي الصارم. لا يبدأ تنفيذ CG-208 قبل قبول CG-181. هذه القائمة تحدد ما يلزم لإغلاق CG-181، وكل ما فيها يجري على جهاز مختبر تملكه وتفوّضه أنت، لا على جهاز إنتاج.

## المتطلبات المسبقة (مسؤولية المالك)

1. جهاز Windows مختبري واحد مسمّى، مسجّل في Microsoft Entra (Entra joined أو Hybrid joined).
2. ترخيص Microsoft Defender for Endpoint فعّال، والجهاز مسجّل (onboarded) وخدمة SENSE تعمل.
3. الحماية الفورية (Real-time protection) مفعّلة، والحماية السحابية MAPS مفعّلة.
4. صلاحية قراءة فقط على Machines API (`Machine.Read.All`) لحساب مسؤول مخوّل في نفس الـtenant.
5. مرجع موافقة مكتوب: اسم المختبر، المالك، النطاق، تاريخ الموافقة.

## خطوات الجمع على الجهاز

```powershell
./scripts/agent/CyberGuard-Agent.ps1 -OutputPath '<PRIVATE_DIR>/agent.json' -EnrolledBy 'authorized-lab' -CollectMdeBinding -ValidateCloudConnectivity
```

ثم يصدّر المسؤول نتيجة `GET /api/machines` للجهاز نفسه (مرشّح بمعرّف Entra) إلى `<PRIVATE_DIR>/mde-machines.json`، ويسجّل وقت التصدير بتوقيت UTC، ثم:

```powershell
node scripts/import-mde-health.js '<PRIVATE_DIR>/agent.json' '<PRIVATE_DIR>/mde-machines.json' '<ACTUAL_EXPORT_TIME_UTC>' '<PRIVATE_DIR>/enriched.json'
```

## ما يُسلَّم (دون رفع الملفات الخاصة إلى GitHub)

- بصمة SHA-256 لكل من `agent.json` و`mde-machines.json` و`enriched.json`.
- وقت الجمع ووقت التصدير UTC.
- النتيجة المتوقعة والمرصودة: MAPS مفعّل، اختبار الاتصال السحابي ناجح، SENSE يعمل، HealthStatus=Active في البوابة، تطابق فريد لبصمة معرّف Entra.
- مرجع الموافقة.

تبقى الملفات الأصلية في مخزن أدلة خاص. بعد استلام هذه المعلومات يُعاد تشغيل الاختبارات الشاملة ويُوثّق القبول، ثم ينتقل العمل إلى CG-182.

## ما لا يغلق CG-181

- نجاح الاختبارات المحلية أو CI وحده.
- بيانات اصطناعية أو تصدير من جهاز غير مسجّل.
- مطابقة بالاسم أو عنوان IP بدل معرّف Entra.
