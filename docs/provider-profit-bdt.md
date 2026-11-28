# CloFix Provider লাভ হিসাব (বাংলা টাকা)

একজন **provider** CloFix Cloud **license** কেনে, নিজের **server/worker** চালায়, তারপর **client**-কে FileVPS / cloud seat বেচে। এই ডকুমেন্টে সেই মডেলের খরচ–আয়–লাভ **BDT (৳)**-এ উদাহরণসহ দেখানো হয়েছে।

> **দ্রষ্টব্য:** সংখ্যাগুলো **মডেল / উদাহরণ** — আসল লাভ নির্ভর করে আপনার server ভাড়া, client সেল প্রাইস, ব্যান্ডউইথ, ট্যাক্স, এবং ভর্তি হারের উপর। USD→BDT রেট এখানে **৳122 / $1** ধরা হয়েছে (কনসোলের সাধারণ FX অনুমান; প্রয়োজনে বদলান)।

---

## ১) ব্যবসার ফর্মুলা

```
মাসিক লাভ (৳) =
  Client থেকে আয়
  − Server / worker খরচ
  − CloFix license খরচ
  − Bandwidth / IP / backup / অন্যান্য
  − ট্যাক্স ও ফি (যদি থাকে)
```

| খরচের ধরন | কে দেয় | কী |
|---|---|---|
| **CloFix license** | Provider → CloFix | সফটওয়্যার কনসোল (FileVPS, WAF, StateGuard, Billing…) |
| **Server / worker** | Provider → হোস্ট/ডেটানেটার | CPU, RAM, ডিস্ক, পাওয়ার, নেট |
| **Client invoice** | Client → Provider | FileVPS, storage, ইত্যাদি (আপনার Resource Pricing) |

CloFix license **ইনফ্রাস্ট্রাকচার অন্তর্ভুক্ত নয়** — license আলাদা, server আলাদা, client bill আলাদা।

---

## ২) CloFix license (USD → BDT)

| প্ল্যান | USD / মাস | ≈ BDT / মাস (×122) | ক্যাপাসিটি (সারাংশ) |
|---|---:|---:|---|
| **Launch** | $149 | **৳18,178** | 1 worker · 50 active VPS |
| **Team** | $399 | **৳48,678** | 5 workers · 500 active VPS |
| **Provider** | $999 | **৳121,878** | 25 workers · 2,500 active VPS |
| **Enterprise** | Custom | Custom | বড় ফ্লিট / SLA |

বার্ষিক: মাসিক × 10 (২ মাস ফ্রি) — Launch ≈ **৳1,81,780 / বছর** ($1,490)।

---

## ৩) Server খরচ (উদাহরণ)

একটি worker-এর জন্য সাধারণ ইউরোপীয় dedicated ধরুন (সংখ্যা বাজার অনুযায়ী বদলাবে):

| Worker সাইজ | ≈ USD / মাস | ≈ BDT / মাস | কেন |
|---|---:|---:|---|
| 32 GB RAM worker | $45 | **৳5,490** | ছোট প্যাক |
| **64 GB RAM worker** | **$70** | **৳8,540** | মাঝারি MSP |
| 128 GB RAM worker | $120 | **৳14,640** | ঘন প্যাক |

CloFix **RAM overcommit করে না** — যত GB client-কে allocate করবেন, worker-এ তত free RAM লাগবে।  
Idle guest ছোট হলেও (**~1.6 MB** host idle), **placement** allocated RAM দিয়ে হিসাব হয়।

---

## ৪) Client-কে কী দামে বেচবেন (উদাহরণ সেল প্রাইস)

প্রতিযোগী রেফারেন্স (≈ 6 vCPU / 12 GB): Contabo ~$8–12 · Hetzner mid · Linode ~$96 (6/16) · DigitalOcean ~$112।

**বাংলাদেশ / MSP সেল সাজেশন (৬ vCPU · ১২ GB):** Contabo-এর সাথে প্রাইস ওয়ার না করে **৳৩,৫০০–৫,৫০০ / মাস** টার্গেট করুন (≈ $29–45) — US cloud-এর চেয়ে সস্তা, CloFix security/console সহ premium।

অন্যান্য উদাহরণ প্যাক:

| FileVPS প্যাক | সেল (৳/মাস) | ≈ USD |
|---|---:|---:|
| 1 vCPU · 1 GB | ৳800 | ~$6.5 |
| 2 vCPU · 2 GB | ৳1,500 | ~$12 |
| 2 vCPU · 4 GB | ৳2,500 | ~$20 |
| **6 vCPU · 12 GB** | **৳4,500** | **~$37** |
| 8 vCPU · 16 GB | ৳7,000 | ~$57 |

আপনার আসল রেট: **Settings → Resource Pricing** (CPU/RAM/SSD unit) বা catalog plan।

---

## ৫) সিনারিও A — Launch + 1× 64 GB worker + 6/12 GB seats

**ধরুন**
- License: Launch → **৳18,178**
- Server: 1× 64 GB → **৳8,540**
- Client প্যাক: 6 vCPU / 12 GB @ **৳4,500**/মাস  
- Capacity (no overcommit): `64 ÷ 12 ≈ 5` VPS (হোস্টের জন্য একটু মার্জিন রাখুন)

| লাইন | BDT / মাস |
|---|---:|
| আয় (5 × ৳4,500) | **৳22,500** |
| − Server | −৳8,540 |
| − CloFix Launch | −৳18,178 |
| **লাভ** | **৳−4,218** (লস) |

এই সাইজে শুধু ৫টা বড় VPS + Launch license দিয়ে **মাস শুরুতে লস** হতে পারে।  
বড় seat-এ লাভ বাড়াতে: **বেশি worker**, **সস্তা host**, বা **মিশ্র ছোট VPS**, অথবা **Team** এ গিয়ে license/VPS অনুপাত কমান।

---

## ৬) সিনারিও B — একই worker, ছোট VPS মিক্স (ঘন প্যাক) ✅

**ধরুন** একই 64 GB worker-এ ছোট seat বিক্রি:

| প্যাক | সংখ্যা | RAM ব্যবহার | সেল ৳ | আয় ৳ |
|---|---:|---:|---:|---:|
| 2 GB | 10 | 20 GB | ৳1,500 | ৳15,000 |
| 4 GB | 8 | 32 GB | ৳2,500 | ৳20,000 |
| 1 GB | 8 | 8 GB | ৳800 | ৳6,400 |
| **মোট** | **26 VPS** | **60 GB** | | **৳41,400** |

| লাইন | BDT / মাস |
|---|---:|
| আয় | **৳41,400** |
| − Server | −৳8,540 |
| − CloFix Launch | −৳18,178 |
| **লাভ** | **৳14,682** |

≈ **৳১৪,৭০০ / মাস / worker** (ট্যাক্স/ব্যান্ডউইথ আগে)।  
এখানেই CloFix-এর **share OS / share kernel** ঘনত্বের লাভ দেখা যায়।

---

## ৭) সিনারিও C — Team license + 3 workers (স্কেল)

**ধরুন**
- License: Team → **৳48,678** (৫ worker পর্যন্ত)
- Servers: 3 × 64 GB → 3 × ৳8,540 = **৳25,620**
- প্রতি worker-এ সিনারিও B-র মতো আয় **৳41,400**

| লাইন | BDT / মাস |
|---|---:|
| আয় (3 × ৳41,400) | **৳1,24,200** |
| − Servers | −৳25,620 |
| − CloFix Team | −৳48,678 |
| **লাভ** | **৳49,902** |

≈ **৳৫০,০০০ / মাস** গ্রস মডেল লাভ (৩ worker)।  
Worker বাড়ালে Team license amortize হয় — per-worker software খরচ কমে।

---

## ৮) সিনারিও D — Provider প্ল্যান + ১০ worker

| লাইন | BDT / মাস |
|---|---:|
| আয় (10 × ৳41,400) | **৳4,14,000** |
| − Servers (10 × ৳8,540) | −৳85,400 |
| − CloFix Provider | −৳1,21,878 |
| **লাভ** | **৳2,06,722** |

≈ **৳২.০৭ লাখ / মাস** মডেল লাভ (১০ worker, ভর্তি ধরে)।

---

## ৯) ৬ vCPU / ১২ GB আলাদা করে দেখলে

বড় seat-এর **প্রতি VPS মার্জিন** (শুধু server RAM ভাগ + সেল প্রাইস):

```
Worker 64 GB ≈ ৳8,540
প্রতি 12 GB seat-এর server খরচ ≈ ৳8,540 × (12/64) ≈ ৳1,601
Client সেল ৳4,500
Seat-level গ্রস (license ছাড়া) ≈ ৳4,500 − ৳1,601 = ৳2,899
```

License মাথাপিছু (Launch, ৫টা 12 GB seat):

```
৳18,178 ÷ 5 ≈ ৳3,636 / VPS
লাভ ≈ ৳2,899 − ৳3,636 = ৳−737  → বড় seat একা Launch ভর্তে লস
```

**সিদ্ধান্ত:** বড় VPS বেচতে হলে **বেশি seat ভর্তি**, **সস্তা host**, বা **ছোট VPS মিক্স** দিয়ে license কভার করুন; অথবা সেল প্রাইস বাড়ান (যেমন ৳৬,০০০+)।

---

## ১০) দ্রুত চেকলিস্ট (provider)

1. CloFix license নিন (Launch দিয়ে পাইলট → Team/Provider)।  
2. Worker enroll করুন (mTLS)।  
3. **Settings → Resource Pricing** এ CPU/RAM/SSD রেট সেট করুন (Standard / Low-cost)।  
4. Client-কে FileVPS বিক্রি করুন; **Billing → Live Resources** দিয়ে মাল্টি-লাইন ইনভয়েস।  
5. Protection Mode + StateGuard + Secure SSH OTP ডেমো করে premium প্রাইস জাস্টিফাই করুন।  
6. প্রতি মাসে: আয় − server − license = লাভ (এই শিট আপডেট করুন)।

---

## ১১) আপনার নিজের নম্বর বসানোর টেমপ্লেট

```
FX (BDT per USD)        = 122
License USD             = ____
License BDT             = License USD × FX
Workers                 = ____
Cost per worker BDT     = ____
Server total BDT        = Workers × Cost per worker
Avg sell per VPS BDT    = ____
Active VPS sold         = ____
Revenue BDT             = Active VPS × Avg sell
Other cost BDT          = ____   (IP, bandwidth, backup…)
Profit BDT              = Revenue − Server total − License BDT − Other
```

---

## ১২) সারাংশ

| মডেল | আনুমানিক মাসিক লাভ (BDT) |
|---|---:|
| Launch + 1 worker + শুধু ৫×(6/12) @ ৳4,500 | **লস** সম্ভব |
| Launch + 1 worker + ঘন ছোট VPS মিক্স | **≈ ৳১৫ হাজার** |
| Team + 3 workers + ঘন মিক্স | **≈ ৳৫০ হাজার** |
| Provider + 10 workers + ঘন মিক্স | **≈ ৳২ লাখ** |

**মূল কথা:** Provider লাভ আসে **(১) ঘন FileVPS প্যাকিং**, **(২) DO/Linode-এর নিচে কিন্তু Contabo-এর উপরে স্মার্ট সেল প্রাইস**, **(৩) license amortize করতে যথেষ্ট active VPS** থেকে — শুধু বড় 12 GB seat দিয়ে Launch শুরু করলে প্রথমে লস হতে পারে।

সম্পর্কিত পেজ: [CloFix Cloud pricing](https://clofix.com/clofix-cloud#cloud-pricing) · [FileVPS layers](https://clofix.com/clofix-cloud#filevps-architecture) · [Client features](./client-features.md)
