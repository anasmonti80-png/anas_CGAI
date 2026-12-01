# CG-196 — Emergency Access Governance (متحقق هندسيًا؛ تحقق خارجي ناقص)
## النطاق
جرد وصفي مخول لحسابات الطوارئ (Break-glass)، اختبارات الاسترجاع الدورية، رصد كل تسجيل دخول وتغيير عامل أو امتياز، ومراجعة أدلة الموافقة على سحب امتياز حساس من حساب طوارئ. لا مصادقة فعلية أو جمع/استرجاع سر أو إنشاء حساب أو تغيير عامل أو دور أو موفر خارجي.
- معرفات الحساب والموافق وطالب الطلب توحّد حالة الأحرف ثم تُجزأ SHA-256 ضمن النطاق (كمعرفات ثابتة من مصدر واحد)، وجهات التعطل والتبعيات تعامل بالطريقة نفسها؛ معرفات المسار والدور والحدث والطلب مجزأة أيضًا. أصل القياس ومعرّف الحدث مرتبطان بالبصمة والتوقيت، لا قبول لاسم مضيف أو عنوان شبكة أو origin/raw fields. خريطة المعرفات لدى المشغل.
- لكل حساب: بيئة cloud/on-prem، جهة التعطل المفترضة، مسار الاسترجاع وتبعياته، تغطية التبعيات، ضوابط معلنة (سحابي مستقل للبيئة السحابية، مسؤول دائم، عامل مقاوم للتصيد ومختلف عن الإداري العادي، مراقبة، تخزين آمن، دليل إجرائي مراجع). الاختبار لا يعد جاهزًا إلا إذا أثبت المصدر تسجيل دخول ومهمة إدارة ووصول تنبيه، في 90 يومًا، تحت نفس فرضية التعطل، وتغطية نشاط منذ الاختبار؛ تغيير عامل أو امتياز لاحق ناجح أو مجهول يبطل الجاهزية المبلغ عنها حتى اختبار جديد. لا استنتاج إنفاذ فعلي من هذه الحقول.
- مساران مستقلان بحسب المصدر يتطلبان حسابين مختلفين في البيئة وجهة التعطل نفسها، مسارين مختلفين وتبعيات غير متقاطعة لا تشمل الجهة المعطلة ودليلين مستقلين. النتيجة الإجمالية تثبت وجود زوج مُبلغ عنه فقط وليس تغطية جميع الجهات.
- التنبيه محلي على كل حدث مُبلغ به ضمن النطاق: CG-EMERGENCY-USE-196، CG-EMERGENCY-FACTOR-196، CG-EMERGENCY-PRIVILEGE-196 (high)، بما يشمل محاولة فاشلة أو نتيجة مجهولة. نفس الحدث من نفس المصدر والنطاق لا يكرر التنبيه عند إعادة التصدير. لا إثبات أن النشاط غير مصرح بمجرد التنبيه.
- مراجعة سحب امتياز من حساب طوارئ معلوم: طلب محدد الهدف والدور والطالب، صلاحية الطلب لا تتجاوز 7 أيام، موافقتان مستقلتان على الأقل مختلفتان عن الطالب والهدف مع تخويل مُبلغ عنه ودليل قرار ودليل تخويل. رفض أو مجهول، أو دليل قرار متكرر في طلب آخر، أو تغطية ناقصة، أو أثر غير مثبت، أو انتهاء يوقف المراجعة. يحسب أثر جميع الطلبات غير المنتهية، ويتطلب بقاء زوج مستقل للبيئة وجهة التعطل الخاصة بالهدف. أقصى نتيجة review-only؛ لا صلاحية لتنفيذ السحب، ولا تفويض للمزود ولا إثبات صحة الموافقات. طلبات لأهداف غير مجرودة تظل hold.
- GET /api/emergency-access للمسؤول والمحلل كاملي المواقع والمجالات، واجهة عربية وإنجليزية. مصدر ملغى أو قديم أو تقرير منتهية نافذته منذ أكثر من 7 أيام لا يعرض كجرد حالي.
## تشغيل الاستيراد
`node scripts/emergency-access.js --scope-ref <مرجع-غير-سري> --authorization-ref <مرجع-غير-سري> --start <UTC> --end <UTC> --input metadata.json --output minimized.json`
الجذر coverage (accounts/activity/withdrawals: collected/partial/unavailable), accounts, activity, withdrawals:
- accounts [{principal_id,environment,failure_domain_id,recovery_path_id,recovery_dependencies,dependency_coverage,cloud_only,permanent_admin,phishing_resistant,different_factor,monitored,secure_storage,runbook_reviewed,test:{at,outage_domain_id,signin,admin_task,alert_delivery,evidence_sha256},evidence_sha256}]. الضوابط yes/no/unknown، نتائج الاختبار pass/fail/unknown؛ null للاختبار/دليل مجهول، مع عدم ادعاء نجاح.
- activity [{principal_id,event_id,kind,at,outcome,evidence_sha256}]؛ الأحداث sign-in/factor-change/privilege-change ونتيجة reported-success/reported-failure/unknown.
- withdrawals [{request_id,target_principal_id,requester_id,role_id,requested_at,expires_at,impact_review,impact_evidence_sha256,approvals:[{approver_id,decision,authorized,authority_evidence_sha256,at,evidence_sha256}],evidence_sha256}]. impact_review: reported-safe/reported-unsafe/unknown، decision: approve/reject/unknown، authorized yes/no/unknown.
- SHA-256 الأدلة 64 حرفًا hex صغيرًا (مرجع فقط؛ ليست برهانًا مستقلًا). 50 حسابًا، 30 تبعية، 500 حدث، 100 طلب، 10 موافقات لكل طلب، نافذة لا تتجاوز 90 يومًا، مدخل 10 MiB، ناتج حد القياس 2 MiB؛ لا قص صامت.
- ربط القواعد الثلاثة بمرجع ATT&CK (T1078؛ T1098) وD3FEND (D3-ANET/DAM/AZET) وسجل اختبار النجاح الفعلي لكل قاعدة، كإشارات وضع ومراجعة لا كدليل اختراق.
## مراجع رسمية
- https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access
- https://learn.microsoft.com/en-us/security/benchmark/azure/mcsb-v2-privileged-access
- https://learn.microsoft.com/en-us/entra/architecture/security-operations-privileged-accounts
- https://attack.mitre.org/techniques/T1078/
- https://attack.mitre.org/techniques/T1098/
- https://d3fend.mitre.org/technique/d3f%3AAuthenticationEventThresholding/
## التحقق والمتبقي
الاختبارات المركزة 9/9؛ اختبارات الربط والميزة 15/15؛ فحص التشغيل 233/233. الفحص الشامل الأول فشل في CG-110 بسبب القواعد الثلاثة غير المرتبطة؛ أضيفت الخرائط واختبار النجاح الفعلي. المجموعة الشاملة النهائية مرتين 642 ناجحًا واختبار واحد متخطى خاص بمنصة أخرى وصفر فشل. بصمة المصدر 27f28a2866749ba2ce57335782ad3ad51ec18869de03fc5218ce0c1d5f55cc1b. الدليل artifacts/cg196-local-evidence.json. Chromium المحلي غير مكتمل؛ اعتمدنا دليل Chromium الحقيقي في CI أدناه. تحقق خارجي ناقص: حسابات فعلية مخولة، أدلة اختبار مستقل فعلي مع تعطل مصرح به ومراقبة نشاط وعوامل وتأكيد وصول التنبيهات، إثبات استقلال الاسترجاع، موافقات فعلية مستقلة مخولة ومربوطة بهدف ودور وطلب، ومراجعة أثر وسحب في بيئة اختبار معزولة منفصلة التصريح؛ لا تنفيذ مزود من CyberGuard. القبول يبقى جزئيًا.

## دليل CI الفعلي المكتمل
المصدر ccac536eb82db8e79d2a86212baea2e493b0d414 والتشغيل 46657036904: Windows وUbuntu 642 ناجحًا واختبار واحد خاص بمنصة أخرى متخطى وصفر فشل لكل منهما؛ macOS 641 ناجحًا واختباران متخطيان خاصان بمنصات أخرى وصفر فشل. الفحص التشغيلي 233/233 على كل منصة. Chromium الحقيقي على Ubuntu أكد cg196_emergency_access_ui بالعربية والإنجليزية دون أخطاء صفحة؛ البصمات مطابقة للتحقق المحلي. الدليل artifacts/cg196-ci-evidence.json. التحقق الهندسي المتاح مكتمل؛ تحقق خارجي ناقص وقبول جزئي؛ التالي CG-197.
