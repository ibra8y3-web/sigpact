# SIGPACT in plain words | سيجباكت بكلام بسيط

[English](#english) | [العربية](#arabic)

---

<a id="english"></a>
## English

*For people who do not write code.*

### The problem
Imagine you plan a trip. One company books the flight, another books the hotel, a third takes the payment. Today, AI assistants from different companies can start doing this kind of work together. But what happens if the flight is booked, the payment fails, and the hotel is half booked? Who did what? Who pays? Who undoes the mess? And how can anyone prove it afterwards?

### What SIGPACT is
SIGPACT is a set of **rules** (a protocol) and a **first working example** (code) that lets several independent AI agents do one job together, safely.

Think of it as a **notary plus a checklist**:

- **Every message is signed.** Like a signature on paper, but mathematical. Nobody can say "I never agreed".
- **There is a clear list of stages**, like a parcel tracking page: created, proposed, accepted, running, waiting for approval, done. A transaction can only move in allowed ways.
- **A human can be asked.** For risky steps, the system stops and waits for a real person to say yes or no.
- **There is an undo plan.** If step 3 fails, steps 1 and 2 are undone in reverse order.
- **When nobody is sure, it stops.** It does not guess. It asks a human operator to look.
- **It leaves a receipt file.** Anyone can check the file later, offline, and see if the story is honest.

### The four roles
| Role | Everyday picture |
|---|---|
| Initiator | The customer who asks for the job |
| Coordinator | The project manager who keeps the order of steps |
| Participant | A company that does one step and signs a receipt |
| Approver | The person who must say "yes" for risky steps |

### A short story
1. Sara asks her assistant to book a trip (Initiator).
2. The coordinator proposes the plan to the airline and the hotel agents.
3. They accept. Each one signs.
4. The airline books. It sends a signed receipt.
5. The payment is large, so the system asks Sara: "Approve 500?" She says yes (signed).
6. The hotel books, the payment goes through, the transaction is marked COMPLETED.
7. If the hotel had failed, the airline booking would be cancelled, in the right order, and the file would show exactly that.

### What SIGPACT is **not**
- It is **not a product** you can install and use today.
- It is **not** an AI model. It does not decide what the agents think.
- It is **not security reviewed**. A **prototype** only. Do not use it for real money or real data.
- The test "companies" are **simulated** on one computer.

### What was tested
It was checked with automatic tests (86 in the main Rust part, plus tests for the Python and TypeScript kits) and with official A2A and MCP client libraries (two well-known standards for AI agents) in Python and Node. It was **not** tested on the real internet, with real companies, or by outside security experts.

### Words you may meet
- **Protocol**: an agreed set of rules for talking.
- **Signature**: proof that a message came from a specific party and was not changed.
- **A2A, MCP**: public standards that let AI agents talk to tools and to each other.
- **Evidence bundle**: the receipt file of a whole transaction.

---

<a id="arabic"></a>
<div dir="rtl" lang="ar">

## العربية

*لأي حد مش مبرمج.*

### المشكلة
تخيل إنك بتنظم رحلة. شركة بتحجز الطيران، وشركة تانية بتحجز الفندق، وشركة تالتة بتاخد الفلوس. دلوقتي مساعدات الذكاء الاصطناعي من شركات مختلفة بدأت تشتغل مع بعض في حاجات زي دي. بس لو الطيران اتحجز، والدفع فشل، والفندق اتحجز نص حجز؟ مين عمل إيه؟ مين يدفع؟ مين يرجّع الأمور زي ما كانت؟ وإزاي أي حد يثبت اللي حصل بعد كده؟

### إيه هو سيجباكت (SIGPACT)؟
سيجباكت هو مجموعة **قواعد** (بروتوكول) مع **أول مثال شغال** (كود)، بيخلّي أكتر من وكيل ذكاء اصطناعي، من جهات مستقلة، ينفذوا شغلانة واحدة مع بعض بشكل آمن.

اعتبره **كاتب عدل مع قائمة مراجعة**:

- **كل رسالة عليها توقيع.** زي التوقيع على الورق، بس رياضي. محدش يقدر يقول «أنا ماوافقتش».
- **فيه مراحل واضحة**، زي صفحة تتبع الشحنة: اتعملت، اتقدمت، اتقبلت، شغالة، مستنية موافقة، خلصت. والعملية مابتتحركش غير بالطرق المسموحة.
- **ممكن يسأل إنسان.** في الخطوات الخطيرة، النظام بيقف ويستنى شخص حقيقي يقول آه أو لأ.
- **فيه خطة تراجع.** لو الخطوة 3 فشلت، الخطوتين 1 و2 بيتلغوا بالعكس.
- **لو مفيش حد متأكد، بيقف.** مابيخمنش. بيطلب من مسؤول بشري يراجع.
- **بيسيب ملف إيصال.** أي حد يقدر يفحص الملف بعدين، من غير إنترنت، ويشوف القصة سليمة ولا لأ.

### الأدوار الأربعة
| الدور | الصورة في الحياة |
|---|---|
| المبادر (Initiator) | العميل اللي طلب الشغلانة |
| المنسّق (Coordinator) | مدير المشروع اللي بيحافظ على ترتيب الخطوات |
| المشارك (Participant) | شركة بتنفذ خطوة وتوقّع إيصال |
| المُوافِق (Approver) | الشخص اللي لازم يقول «موافق» في الخطوات الخطيرة |

### قصة قصيرة
1. سارة طلبت من مساعدها يحجز رحلة (دي المبادِرة).
2. المنسّق بيعرض الخطة على وكيل شركة الطيران ووكيل الفندق.
3. الاتنين بيقبلوا، وكل واحد بيوقّع.
4. الطيران بيحجز ويبعت إيصال موقّع.
5. مبلغ الدفع كبير، فالنظام بيسأل سارة: «توافقي على 500؟» وهي بتقول آه (بتوقيعها).
6. الفندق بيحجز، والدفع بيتم، والعملية تتعلّم «مكتملة» (COMPLETED).
7. لو الفندق كان فشل، كان حجز الطيران هيتلغي بالترتيب الصح، والملف كان هيوضّح ده بالظبط.

### سيجباكت **مش** إيه؟
- **مش منتج** تقدر تنزّله وتستخدمه النهارده.
- **مش** نموذج ذكاء اصطناعي. مابيقررش الوكلاء بيفكروا إزاي.
- **ماتراجعش أمنيًا.** هو **نموذج أولي** بس. ماتستخدموش في فلوس حقيقية أو بيانات حقيقية.
- «الشركات» في الاختبارات **متمثّلة (محاكاة)** على جهاز واحد.

### اتجرّب إزاي؟
اتفحص باختبارات تلقائية (86 اختبار في الجزء الأساسي بلغة Rust، وغيرهم لمجموعتي بايثون وتايب سكريبت)، ومع مكتبات العملاء الرسمية لمعياري A2A وMCP (معيارين معروفين لوكلاء الذكاء الاصطناعي) في بايثون وNode. لكن **ماتجرّبش** على الإنترنت الحقيقي، ولا مع شركات حقيقية، ولا راجعه خبراء أمن من بره.

### كلمات ممكن تقابلها
- **بروتوكول**: مجموعة قواعد متفق عليها للتخاطب.
- **توقيع**: دليل إن الرسالة جاية من طرف معيّن ومحدش غيّرها.
- **A2A وMCP**: معايير عامة بتخلّي وكلاء الذكاء الاصطناعي يتكلموا مع الأدوات ومع بعض.
- **حزمة الأدلة (evidence bundle)**: ملف الإيصال الكامل للعملية.

</div>
