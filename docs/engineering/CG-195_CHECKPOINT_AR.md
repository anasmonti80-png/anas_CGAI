# CG-195 — Service-Account Secret Minimization (متحقق هندسيًا؛ تحقق خارجي ناقص)
## النطاق
جرد وصفي محلي لحسابات الخدمات والتطبيقات وهويات الأحمال في Entra/AWS/GCP/AD/Kubernetes/other؛ لا استدعاء للمزود، لا قراءة أو نسخ أو تخزين سر خام أو مفتاح خاص أو رمز أو شهادة خام، لا تغيير دور أو تدوير/حذف أو ترحيل. يتطلب تصديرًا مُخَوّلًا محضرًا من المشغل، لا تصدير أسرار فعليًا.
- معرّفات الهوية والاعتماد والدور والمنح والنطاق تجزأ SHA-256 بنطاقها، مع حماية حقول الإدخال بقائمة محددة. أصل القياس ومعرّف الحدث مرتبطان ببصمة النطاق والتوقيت دون حقل مزود خام أو شبكة أو مضيف؛ لا قبول لمادة خام إضافية.
- تصنيف الاعتماد (سر تطبيق، مفتاح وصول، كلمة مرور، API key، مفتاح خاص، شهادة، هوية مُدارة، اتحاد، مجهول) من البيانات الوصفية فقط. حالة مُبلغ عنها (نشط/معطل/ملغى/مجهول) مستقلة عن تاريخ الانتهاء. وضع expiry_mode يميز تاريخًا ثابتًا عن عدم انتهاء معلن وعن مجهول وعن اعتماد يديره المزود. حساب العمر بالأيام من التاريخين ومقارنته بالحد الذي يحدده المشغل، وتنبيه قارب الانتهاء خلال 30 يومًا. آخر استخدام المبلغ (null مجهول وليس غير مستخدم)، وإشارة استعمال مبلغ بعد الانتهاء لا تثبت صلاحية. لا استنتاج لوجود سر من الشهادة وحدها؛ جرد فئات الاعتماد طويلة المدى.
- الأدوار: عضوية/منح مباشر أو موروث، حالة المنح، نطاق التفويض من المؤسسة للمورد، تصنيف الصلاحية والتغطية وحالة wildcard المبلغ عنها. تنبيه للدور الواسع/الإداري أو نطاق واسع أو wildcard؛ أدوار غير محددة أو مخصصة تُراجع ولا تثبت الأقل صلاحية. لا محاكاة لمحرك صلاحيات المزود أو حساب فعال لكل الإذونات.
- توصية مراجعة Managed Identity أو Workload Federation عند دعم مُبلغ عنه مع دليل SHA-256. لا توصية ترحيل جاهز بلا دليل دعم؛ حتى مع وجوده يجب التحقق من متطلبات التطبيق والثقة والصلاحيات والاختبار المعزول. إذا كانت بيانات الاعتماد ناقصة أو غير معلومة تُوصى استكمال الجرد. لا ادعاء ترحيل أو إثبات إنفاذ. لا رقم نهائي عند التغطية الجزئية/المجهولة؛ العدد المرصود فقط منفصل؛ التقرير القديم (أكثر من سبعة أيام) أو المصدر القديم/الملغى لا يعرض كجرد حالي.
- الواجهة العربية والإنجليزية وعرض GET /api/service-account-secrets فقط لمسؤول/محلل كامل المواقع والمجالات. لا كتابة أو استرجاع أسرار.
## تشغيل الاستيراد
`node scripts/service-account-secrets.js --scope-ref <مرجع-غير-سري> --authorization-ref <مرجع-غير-سري> --export-at <UTC> --max-lifetime-days 90 --input metadata.json --output minimized.json`
90 مثال لسياسة تشغيل يحددها المشغل، لا حدًا موحدًا لمزودي IAM. الجذر coverage (collected/partial/unavailable) وidentities:
- provider, identity_id, kind, credential_coverage, role_coverage, evidence_sha256.
- credentials [{credential_id,kind,state,created_at,expiry_mode,expires_at,last_used_at,evidence_sha256}].
- roles [{assignment_id,role_id,scope_id,scope_kind,privilege,wildcard,state,grant_type,evidence_sha256}].
- alternatives: managed_identity وworkload_federation، لكل منهما support (supported/not-supported/unknown) وevidence_sha256 (null للمجهول). الدليل المطلوب للمعلومة المحددة ليس إثباتًا مستقلًا بمجرد البصمة.
- حدود 200 هوية، 100 بيانات اعتماد و150 دورًا لكل هوية؛ 10 MiB مدخلًا، حد القياس العام 2 MiB ناتجًا؛ لا قص صامت. التواريخ UTC، القيمة null عندما لا يملك المصدر تاريخًا. لا تمرير القيمة السرية في credential_id؛ استخدم معرّفًا وصفيًا ثابتًا، خريطة الأسماء لدى المشغل فقط.
## مراجع رسمية
- NIST IR 8587 https://csrc.nist.gov/pubs/ir/8587/final
- https://learn.microsoft.com/en-us/entra/identity-platform/security-best-practices-for-app-registration
- https://learn.microsoft.com/en-us/entra/workload-id/workload-identity-federation
- https://docs.cloud.google.com/iam/docs/best-practices-for-managing-service-account-keys
- https://docs.cloud.google.com/iam/docs/best-practices-service-accounts
- https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html
## التحقق والمتبقي
الاختبارات المركزة 9/9؛ فحص التشغيل 231/231؛ المجموعة الشاملة مرتين 635 ناجحًا واختبار واحد متخطى خاص بمنصة أخرى وصفر فشل. بصمة المصدر 32551489d00173614978d90539e9e2702956466f55d25f1fc20bcde4d739acfd. الدليل artifacts/cg195-local-evidence.json. Chromium المحلي غير مكتمل؛ اعتمدنا دليل Chromium الحقيقي في CI أدناه. تحقق خارجي ناقص: جرد وصفي مخول حقيقي لكل مزود مستهدف، تواريخ الصلاحية ودليل اتساع الأدوار وفعالية الصلاحيات الفعلية، إثبات قابلية Managed Identity/Workload Federation ونجاح مصادقة بديلة في مختبر مخول مستقل مع خطة الرجوع؛ لا يجمع أي سر خام ولا ينفذ تغيير مزود. قبول جزئي حتى توفر الدليل.

## دليل CI الفعلي المكتمل
المصدر bfb977908fbb594b80d5fc67af0d4a0ae55b3a52 والتشغيل 46654612814: Windows وUbuntu 635 ناجحًا واختبار واحد متخطى خاص بمنصة أخرى وصفر فشل لكل منهما؛ macOS 634 ناجحًا واختباران متخطيان خاصان بمنصات أخرى وصفر فشل. الفحص التشغيلي 231/231 على كل منصة. Chromium الحقيقي على Ubuntu أكد cg195_service_account_secret_ui بالعربية والإنجليزية دون أخطاء صفحة؛ البصمات مطابقة للتحقق المحلي. الدليل artifacts/cg195-ci-evidence.json. التحقق الهندسي المتاح مكتمل؛ تحقق خارجي ناقص وقبول جزئي؛ التالي CG-196.
