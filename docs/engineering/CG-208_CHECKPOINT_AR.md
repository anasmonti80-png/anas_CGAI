# CG-208 — تكافؤ حماية IPv4 وIPv6

يستورد حقل address_parity لكل قطاع موجود في جرد CG-203. تقارن اللوحة السماح والمنع لنفس غرض السياسة بين IPv4 وIPv6، بحسب الربط الوارد في التصدير. تبقى نتيجة المقارنة غير مكتملة إن غاب الدليل على إحدى العائلتين أو لم تتوفر قواعد قابلة للمقارنة. تظهر نتيجة اختلاف السياسة متى ورد دليل عليها.

يعرض النظام RA Guard وسياسات Neighbor Discovery بشكل مستقل، مع حالة «غير مدعوم» أو «غير معروف» عند الحاجة. التكافؤ المبلّغ عنه يخص القواعد الواردة، ولا يثبت تطبيقها الفعلي. لا يرسل النظام حركة اختبار إلى الشبكة ولا يعدل الجدار الناري. [مرجع RA Guard](https://www.rfc-editor.org/rfc/rfc6105.html).

استخدم `node scripts/microsegmentation.js --input authorized-metadata.json --output telemetry.json`. تبين [العينة الاصطناعية](../../tests/helpers/microsegmentation-fixture.js) الحقول. اجتاز GitHub Actions على المنصات الثلاث وفحص Chromium باللغتين. الدليل artifacts/cg208-ci-evidence.json. يلزم للتحقق الخارجي جرد مخوّل لقطاعات مزدوجة، ومخرجات سياسة لكل عائلة، ودليل على RA Guard وسياسة Neighbor Discovery عند دعمها.
