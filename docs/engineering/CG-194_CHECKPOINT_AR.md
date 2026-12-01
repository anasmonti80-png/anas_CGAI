# CG-194 — OAuth Token and Session Life Cycle (متحقق هندسيًا؛ تحقق خارجي ناقص)
## النطاق
جرد بيانات وصفية من تصدير مخول محليًا، لمُصدري الرموز والجمهور والمفاتيح ومدة الصلاحية وإشارات إعادة الاستخدام وقدرات الإبطال في SSO وAPI وأدوات الدعم. لا يتم استدعاء المزود أو تحليل رمز خام أو جلب مفتاح أو تنفيذ أي إبطال أو إنهاء جلسة.
- معرّفات المُصدر، التطبيق، الجمهور، kid والأحداث مجزأة بنطاقها SHA-256 مع مراعاة حالة الأحرف. يُربط الحدث بالمُصدر والتطبيق والسطح المحدد، ويُرفض التكرار أو الربط غير الصحيح. معرّف أصل القياس مرتبط ببصمة النطاق ولا يحمل اسم مضيف أو عنوان شبكة. يُرفض أي حقل غير معروف، ولا تُخزّن الرموز أو مواد المفاتيح الخام. خريطة المعرفات تبقى تحت إدارة المشغل.
- التحقق من بيانات HTTP/HTTPS، تغطية الجرد، والتحقق المُبلغ عنه من issuer/audience/expiry/signature/algorithm allowlist، ونوع المفتاح وحالته وخوارزميته وانتهائه. لا تُستنتج مصادقة أو صحة توقيع فعلية من التقرير.
- مصفوفة مستقلة لكل من access-token وrefresh-token وid-token وsso-session وapp-session وsupport-session؛ مدة الصلاحية ومصدرها وإنفاذها المُبلغ، وإمكانية الإبطال/الاستعلام أو التقييم المستمر أو إنهاء الجلسة حسب النوع. إقرار الإبطال ليس إثباتًا لانتهاء الجلسة؛ رفض الوصول عند إعادة الفحص يخص الفحص فقط، ولا يثبت انقطاع جميع الجلسات. تبقى execution_allowed وprovider_enforcement_verified وall_sessions_terminated false.
- إشارات replay/reuse وduplicate-use منفصلة، وتغطية غير متاحة ليست صفرًا. لا يُثبت اختراق من هذه الإشارات. التقارير القديمة (نهاية النافذة أكثر من سبعة أيام) أو المصدر القديم/الملغى لا تعرض جردًا حاليًا. واجهة عربية/إنجليزية وGET /api/oauth-lifecycle للمسؤول والمحلل كاملي النطاق فقط.
## تشغيل الاستيراد
`node scripts/oauth-lifecycle.js --scope-ref <نطاق-غير-سري> --authorization-ref <مرجع-غير-سري> --start <UTC> --end <UTC> --input metadata.json --output minimized.json`
المدخل تصدير وصف بيانات تحضيري مخول، لا تصدير رموز ولا JWKS خام ولا بيانات سرية. الجذر:
- coverage: issuers/bindings/signals (collected/partial/unavailable).
- issuers: issuer, provider, keys_coverage, evidence_sha256, checks (issuer/audience/expiry/signature/algorithm_allowlist), keys [{kid,kty,alg,state,expires_at,evidence_sha256}].
- bindings: issuer, app_id, surface (sso/api/support), audience_coverage, audiences, evidence_sha256, lifetimes [{kind,ttl_seconds,source,expiry_enforcement}], revocations [{kind,capability,outcome,checked_at,evidence_sha256}].
- signals: issuer, app_id, surface, event_id, at, kind, result, evidence_sha256.
مرجع الدليل 64 حرفًا hex صغيرًا (SHA-256)، وليس دليلًا مستقلًا بحد ذاته. الحدود: 100 مصدر، 100 مفتاح لكل مصدر، 300 ربط، 40 جمهور لكل ربط، 500 إشارة، 10 MiB للمدخل، والحد العام للقياس للناتج؛ لا قص صامت. المصدر الفعلي والوثائق يبقيان محليين لدى المشغل.
## مراجع معيارية ورسمية
- NIST IR 8587: https://csrc.nist.gov/pubs/ir/8587/final
- OAuth Security BCP: https://www.rfc-editor.org/rfc/rfc9700.html
- Token Revocation: https://www.rfc-editor.org/rfc/rfc7009.html
- Token Introspection: https://www.rfc-editor.org/rfc/rfc7662.html
- Microsoft Entra: https://learn.microsoft.com/en-us/entra/identity/users/users-revoke-access
- https://learn.microsoft.com/en-us/entra/identity/devices/concept-tokens-microsoft-entra-id
## التحقق والمتبقي
الاختبارات المركزة 10/10؛ فحص التشغيل 229/229؛ المجموعة الشاملة مرتين 628 ناجحًا واختبار واحد متخطى خاص بمنصة أخرى وصفر فشل. بصمة المصدر ba376cd61097bc4cd299823d5f77aa60ec0a20c1e54992bdf79ea1c14f08dbba، الدليل artifacts/cg194-local-evidence.json. Chromium المحلي غير مكتمل؛ اعتمدنا أدلة Chromium الحقيقي في CI أدناه. لم يتم جمع دليل مزود فعلي: يلزم تصدير مخول من بيئات SSO/API/دعم حقيقية لربط المُصدر والجمهور ومعلومات المفاتيح بإثبات المصادقة والصلاحية، ودليل replay وإبطال كل نوع وإعادة فحص مستقلة للجلسات النشطة بما فيها جلسات التطبيق والدعم. لا إبطال أو تغييرات مزود من CyberGuard؛ لا قبول كامل بلا دليل خارجي.

## دليل CI الفعلي المكتمل
المصدر 9e6b7df983dadd31e3adbdf74b16f67faca311e1 والتشغيل 46652702879: Windows وUbuntu 628 ناجحًا واختبار واحد خاص بمنصة أخرى متخطى وصفر فشل لكل منهما؛ macOS 627 ناجحًا واختباران متخطيان خاصان بمنصات أخرى وصفر فشل. الفحص التشغيلي 229/229 على كل منصة. Chromium الحقيقي على Ubuntu أكد cg194_oauth_lifecycle_ui بالعربية والإنجليزية دون أخطاء صفحة؛ جميع البصمات مطابقة للتحقق المحلي. الدليل artifacts/cg194-ci-evidence.json. التحقق الهندسي المتاح مكتمل؛ قبول CG-194 يبقى جزئيًا بسبب الأدلة الخارجية. التالي CG-195.
