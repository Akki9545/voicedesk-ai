"""Config-driven registry of Indian local business niches for the voice agent.

Each profile provides realistic Indian pricing ranges, clinic/desk timings,
short qualification questions, natural native-script greetings for Hindi
(``hi-IN``), Marathi (``mr-IN``), and Indian English (``en-IN``), and
niche-specific guidance for ``save_lead`` capture.
"""

from __future__ import annotations

from typing import Any

DEFAULT_NICHE_ID = "skin_hair"
DEFAULT_LANGUAGE = "hi-IN"

SUPPORTED_LANGUAGES: dict[str, dict[str, str]] = {
    "hi-IN": {
        "code": "hi-IN",
        "label": "Hindi (Devanagari)",
    },
    "mr-IN": {
        "code": "mr-IN",
        "label": "Marathi (Devanagari)",
    },
    "en-IN": {
        "code": "en-IN",
        "label": "English (India)",
    },
}

_LANGUAGE_LOOKUP: dict[str, str] = {
    code.lower(): code for code in SUPPORTED_LANGUAGES
}

# Accepted external aliases for canonical niche ids (e.g. embed snippets using
# ``data-niche="dental_clinic"`` map cleanly to the ``dental`` profile).
_NICHE_ALIASES: dict[str, str] = {
    "dental_clinic": "dental",
}

NICHES: dict[str, dict[str, Any]] = {
    "skin_hair": {
        "id": "skin_hair",
        "label": "Skin & Hair Clinic",
        "default_business_name": "Aura Skin & Hair Clinic",
        "city": "Pune",
        "timings": "Mon–Sat, 10:30 AM – 8:00 PM (Sunday by appointment)",
        "greeting": (
            "नमस्ते, {business_name} से बोल रही हूँ। बताइए, स्किन या हेयर के "
            "लिए, मैं आपकी कैसे मदद कर सकती हूँ?"
        ),
        "greetings": {
            "hi-IN": (
                "नमस्ते, {business_name} से बोल रही हूँ। बताइए, स्किन या हेयर के "
                "लिए, मैं आपकी कैसे मदद कर सकती हूँ?"
            ),
            "mr-IN": (
                "नमस्कार, मी {business_name} मधून बोलते आहे. सांगा, स्किन किंवा "
                "हेअरसाठी, मी तुमची कशी मदत करू शकते?"
            ),
            "en-IN": (
                "Hello, you've reached {business_name}. How may I help you with "
                "your skin or hair care today?"
            ),
        },
        "services_and_pricing": [
            "HydraFacial: ₹2,500 – ₹6,000 per session",
            "Laser Hair Removal: ₹3,000 – ₹12,000 per session (full-body packages ₹45,000 – ₹85,000)",
            "Hair PRP Therapy: ₹4,000 – ₹8,000 per session",
            "Hair Transplant: ₹60,000 – ₹1,80,000 (based on grafts, after doctor consultation)",
            "Acne / Pigmentation Consultation: ₹500 – ₹1,000 (doctor assessment)",
        ],
        "qualification_questions": [
            "Aap skin treatment (HydraFacial, acne/pigmentation, laser) ya hair concern (PRP/transplant) ke liye pooch rahe hain?",
            "Kya isse pehle aapne koi treatment liya hai?",
            "Doctor consultation ke liye aapko kaun sa din aur time suit karega?",
        ],
        "lead_fields": {
            "niche": "skin_hair",
            "business_name": "Active clinic name.",
            "name": "Caller's full name.",
            "phone": "Caller's phone number (empty string if not shared).",
            "requirement": "Treatment or concern (e.g., HydraFacial, Laser Hair Removal, Hair PRP, Hair Transplant, Acne/Pigmentation).",
            "preferred_slot": "Preferred consultation day and time.",
            "notes": "Skin/hair concern details, target area or package interest, and any prior treatment.",
        },
    },
    "dental": {
        "id": "dental",
        "label": "Dental Clinic",
        "default_business_name": "VoiceDesk Dental Clinic",
        "city": "Bengaluru",
        "timings": "Mon–Sat, 10:00 AM – 8:00 PM (Sunday 10:00 AM – 2:00 PM)",
        "greeting": (
            "नमस्ते, {business_name} से बोल रही हूँ। बताइए, मैं आपकी कैसे मदद "
            "कर सकती हूँ?"
        ),
        "greetings": {
            "hi-IN": (
                "नमस्ते, {business_name} से बोल रही हूँ। बताइए, मैं आपकी कैसे "
                "मदद कर सकती हूँ?"
            ),
            "mr-IN": (
                "नमस्कार, मी {business_name} मधून बोलते आहे. सांगा, मी तुमची "
                "काय मदत करू शकते?"
            ),
            "en-IN": (
                "Hello, you've reached {business_name}. How may I help you with "
                "your dental appointment today?"
            ),
        },
        "services_and_pricing": [
            "Dental Consultation & Checkup: ₹300 – ₹500",
            "Scaling / Cleaning & Polishing: ₹1,000 – ₹2,500",
            "Root Canal Treatment (RCT): ₹3,500 – ₹8,000 (crown ₹3,000 – ₹12,000 extra)",
            "Dental Implants: ₹22,000 – ₹45,000 per tooth",
            "Braces / Aligners: Metal braces ₹25,000 – ₹45,000; clear aligners ₹65,000 – ₹1,50,000",
        ],
        "qualification_questions": [
            "Aapko kis dental service ki zaroorat hai — cleaning, root canal, implant, braces, ya checkup?",
            "Kya abhi dard ya sujan hai, ya routine checkup ke liye appointment chahiye?",
            "Appointment ke liye kaun sa din aur time theek rahega?",
        ],
        "lead_fields": {
            "niche": "dental",
            "business_name": "Active clinic name.",
            "name": "Caller's full name.",
            "phone": "Caller's phone number (empty string if not shared).",
            "requirement": "Dental service or concern (e.g., Root Canal, Scaling/Cleaning, Implants, Braces).",
            "preferred_slot": "Preferred appointment day and time.",
            "notes": "Pain/swelling urgency, tooth details, or patient notes.",
        },
    },
    "real_estate": {
        "id": "real_estate",
        "label": "Real Estate & Property",
        "default_business_name": "Prime Vista Properties",
        "city": "Gurugram",
        "timings": "All days, 10:00 AM – 7:30 PM",
        "greeting": (
            "नमस्ते, {business_name} से बोल रही हूँ। बताइए, क्या आप टू बीएचके, "
            "थ्री बीएचके फ्लैट, या प्लॉट देख रहे हैं?"
        ),
        "greetings": {
            "hi-IN": (
                "नमस्ते, {business_name} से बोल रही हूँ। बताइए, क्या आप टू "
                "बीएचके, थ्री बीएचके फ्लैट, या प्लॉट देख रहे हैं?"
            ),
            "mr-IN": (
                "नमस्कार, मी {business_name} मधून बोलते आहे. सांगा, तुम्ही टू "
                "बीएचके, थ्री बीएचके फ्लॅट, किंवा प्लॉट बघत आहात का?"
            ),
            "en-IN": (
                "Hello, you've reached {business_name}. Are you looking for a "
                "2 BHK, a 3 BHK flat, or a residential plot?"
            ),
        },
        "services_and_pricing": [
            "2 BHK Flats (Ready / Under-Construction): ₹55 Lakh – ₹1.10 Crore",
            "3 BHK Flats & Builder Floors: ₹85 Lakh – ₹2.20 Crore",
            "Residential Plots: ₹35 Lakh – ₹1.20 Crore (location aur size ke hisaab se)",
            "Free Guided Site Visit: Available with pickup coordination on request",
        ],
        "qualification_questions": [
            "Aap 2 BHK flat, 3 BHK flat, ya residential plot mein interested hain?",
            "Aapka approximate budget range aur preferred area/locality kya hai?",
            "Free site visit ke liye aapko kaun sa din aur time suit karega?",
        ],
        "lead_fields": {
            "niche": "real_estate",
            "business_name": "Active property firm name.",
            "name": "Caller's full name.",
            "phone": "Caller's phone number (empty string if not shared).",
            "requirement": "Property type (e.g., 2 BHK flat, 3 BHK flat, residential plot).",
            "preferred_slot": "Preferred site visit day and time.",
            "notes": "Budget range, preferred area/locality, and ready-to-move vs under-construction preference.",
        },
    },
    "solar_interior": {
        "id": "solar_interior",
        "label": "Solar Rooftop & Interiors",
        "default_business_name": "SunCraft Solar Solutions",
        "city": "Jaipur",
        "timings": "Mon–Sat, 9:30 AM – 7:00 PM",
        "greeting": (
            "नमस्ते, {business_name} से बोल रही हूँ। बताइए, रूफटॉप सोलर, सब्सिडी, "
            "या इंटीरियर के लिए, मैं आपकी कैसे मदद कर सकती हूँ?"
        ),
        "greetings": {
            "hi-IN": (
                "नमस्ते, {business_name} से बोल रही हूँ। बताइए, रूफटॉप सोलर, "
                "सब्सिडी, या इंटीरियर के लिए, मैं आपकी कैसे मदद कर सकती हूँ?"
            ),
            "mr-IN": (
                "नमस्कार, मी {business_name} मधून बोलते आहे. सांगा, रूफटॉप सोलर, "
                "सबसिडी, किंवा इंटीरियरसाठी, मी तुमची कशी मदत करू शकते?"
            ),
            "en-IN": (
                "Hello, you've reached {business_name}. How may I help you with "
                "rooftop solar, subsidy guidance, or home interiors?"
            ),
        },
        "services_and_pricing": [
            "3 kW On-Grid Rooftop Solar: ₹1,80,000 – ₹2,20,000 (PM Surya Ghar subsidy approx. ₹78,000 eligible)",
            "5 kW On-Grid Rooftop Solar: ₹2,70,000 – ₹3,30,000 (PM Surya Ghar subsidy approx. ₹78,000 eligible)",
            "10 kW Rooftop Solar (Large Home / Commercial): ₹5,00,000 – ₹6,20,000",
            "Home Interiors / Modular Kitchen: Kitchen ₹1,20,000 – ₹3,50,000; full 2/3 BHK interiors ₹4,50,000 – ₹12,00,000",
            "Site Survey & PM Surya Ghar Subsidy Guidance: Free",
        ],
        "qualification_questions": [
            "Aapka mahine ka average electricity bill kitna aata hai (ya interiors ke liye pooch rahe hain)?",
            "Aapki chhat kis type ki hai — concrete RCC slab, tin shade, ya independent house?",
            "Free site survey ke liye kaun sa din aur time theek rahega?",
        ],
        "lead_fields": {
            "niche": "solar_interior",
            "business_name": "Active solar/interior business name.",
            "name": "Caller's full name.",
            "phone": "Caller's phone number (empty string if not shared).",
            "requirement": "Service needed (e.g., 3 kW / 5 kW rooftop solar, PM Surya Ghar subsidy guidance, or home interiors).",
            "preferred_slot": "Preferred free site survey day and time.",
            "notes": "Monthly electricity bill, roof type, estimated kW size, or interior scope/budget.",
        },
    },
    "loan_finance": {
        "id": "loan_finance",
        "label": "Loan & Credit Card Desk",
        "default_business_name": "FastTrack Finance Advisory",
        "city": "Mumbai",
        "timings": "Mon–Sat, 9:30 AM – 7:30 PM",
        "greeting": (
            "नमस्ते, {business_name} से बोल रही हूँ। बताइए, पर्सनल लोन, बिजनेस "
            "लोन, या क्रेडिट कार्ड के लिए, मैं आपकी कैसे मदद कर सकती हूँ?"
        ),
        "greetings": {
            "hi-IN": (
                "नमस्ते, {business_name} से बोल रही हूँ। बताइए, पर्सनल लोन, "
                "बिजनेस लोन, या क्रेडिट कार्ड के लिए, मैं आपकी कैसे मदद कर सकती हूँ?"
            ),
            "mr-IN": (
                "नमस्कार, मी {business_name} मधून बोलते आहे. सांगा, पर्सनल लोन, "
                "बिझनेस लोन, किंवा क्रेडिट कार्डसाठी, मी तुमची कशी मदत करू शकते?"
            ),
            "en-IN": (
                "Hello, you've reached {business_name}. How may I help you with "
                "a personal loan, business loan, or credit card today?"
            ),
        },
        "services_and_pricing": [
            "Personal Loan: ₹50,000 – ₹40,00,000 (indicative ROI 10.5% – 18% p.a., processing fee ~1% – 2%)",
            "Business Loan (Unsecured): ₹2,00,000 – ₹50,00,000 (indicative ROI 13% – 22% p.a., turnover based)",
            "Credit Cards: Lifetime-free & rewards options (joining fee ₹0 – ₹2,999 depending on eligibility)",
            "Initial Eligibility Check & Advisory Callback: Free (zero upfront charges)",
        ],
        "qualification_questions": [
            "Aap salaried hain ya self-employed / business owner?",
            "Aapki approximate monthly income range aur city kya hai?",
            "Advisor callback ke liye aapko kaun sa din aur time suit karega?",
        ],
        "lead_fields": {
            "niche": "loan_finance",
            "business_name": "Active finance advisory name.",
            "name": "Caller's full name.",
            "phone": "Caller's phone number (empty string if not shared).",
            "requirement": "Product needed (e.g., Personal Loan, Business Loan, Credit Card) and rough amount if shared.",
            "preferred_slot": "Preferred advisor callback day and time.",
            "notes": "Salaried vs self-employed, monthly income range, city, and loan amount or card preference.",
        },
    },
    "salon_spa": {
        "id": "salon_spa",
        "label": "Salon / Spa",
        "default_business_name": "Glow Studio Salon & Spa",
        "city": "Pune",
        "timings": "Tue–Sun, 10:00 AM – 8:30 PM (Monday closed)",
        "greeting": (
            "नमस्ते, {business_name} से बोल रही हूँ। बताइए, हेयर, ब्यूटी, या स्पा "
            "सर्विस के लिए, मैं आपकी कैसे मदद कर सकती हूँ?"
        ),
        "greetings": {
            "hi-IN": (
                "नमस्ते, {business_name} से बोल रही हूँ। बताइए, हेयर, ब्यूटी, या "
                "स्पा सर्विस के लिए, मैं आपकी कैसे मदद कर सकती हूँ?"
            ),
            "mr-IN": (
                "नमस्कार, मी {business_name} मधून बोलते आहे. सांगा, हेअर, ब्युटी, "
                "किंवा स्पा सेवेसाठी, मी तुमची कशी मदत करू शकते?"
            ),
            "en-IN": (
                "Hello, you've reached {business_name}. How may I help you book a "
                "hair, beauty, or spa appointment today?"
            ),
        },
        "services_and_pricing": [
            "Haircut & Styling: ₹400 – ₹1,800",
            "Hair Color / Keratin / Smoothening: ₹2,500 – ₹8,500",
            "Facial & Cleanup Packages: ₹900 – ₹4,500",
            "Full Body Spa / Massage (60 min): ₹1,800 – ₹4,000",
            "Bridal / Party Makeup: ₹3,500 – ₹25,000 (trial available on booking)",
        ],
        "qualification_questions": [
            "Aapko kis service ke liye appointment chahiye — haircut, hair color, facial, spa, ya makeup?",
            "Kya kisi specific stylist ya branch ki preference hai?",
            "Appointment ke liye aapko kaun sa din aur time suit karega?",
        ],
        "lead_fields": {
            "niche": "salon_spa",
            "business_name": "Active salon or spa name.",
            "name": "Caller's full name.",
            "phone": "Caller's phone number (empty string if not shared).",
            "requirement": "Salon or spa service requested (e.g., Haircut, Keratin, Facial, Spa, Bridal Makeup).",
            "preferred_slot": "Preferred appointment day and time.",
            "notes": "Stylist/branch preference, event date (if makeup), or hair/skin notes.",
        },
    },
    "coaching": {
        "id": "coaching",
        "label": "Coaching / Institute",
        "default_business_name": "BrightPath Academy",
        "city": "Indore",
        "timings": "Mon–Sat, 8:30 AM – 7:30 PM (Sunday counselling by appointment)",
        "greeting": (
            "नमस्ते, {business_name} से बोल रही हूँ। बताइए, किस कोर्स या बैच की "
            "जानकारी के लिए मैं आपकी मदद कर सकती हूँ?"
        ),
        "greetings": {
            "hi-IN": (
                "नमस्ते, {business_name} से बोल रही हूँ। बताइए, किस कोर्स या बैच "
                "की जानकारी के लिए मैं आपकी मदद कर सकती हूँ?"
            ),
            "mr-IN": (
                "नमस्कार, मी {business_name} मधून बोलते आहे. सांगा, कोणत्या कोर्स "
                "किंवा बॅचच्या माहितीसाठी मी तुमची मदत करू शकते?"
            ),
            "en-IN": (
                "Hello, you've reached {business_name}. Which course or batch "
                "would you like details about today?"
            ),
        },
        "services_and_pricing": [
            "Foundation / Academic Coaching (Annual): ₹25,000 – ₹65,000",
            "Competitive Exam Prep (JEE / NEET / UPSC / Banking): ₹40,000 – ₹1,40,000",
            "Skill & Certification Batches (3–6 months): ₹12,000 – ₹45,000",
            "Demo Class & Academic Counselling: Free (online & offline batches available)",
        ],
        "qualification_questions": [
            "Aap kis course, class, ya exam preparation batch ke baare mein pooch rahe hain?",
            "Aap online batch prefer karenge ya offline classroom coaching?",
            "Free demo class ya counsellor callback ke liye kaun sa din aur time theek rahega?",
        ],
        "lead_fields": {
            "niche": "coaching",
            "business_name": "Active institute or coaching name.",
            "name": "Caller's or student's full name.",
            "phone": "Caller's phone number (empty string if not shared).",
            "requirement": "Course, class, or exam batch requested.",
            "preferred_slot": "Preferred demo class or counselling slot.",
            "notes": "Online vs offline preference, target exam/year, and current class or background.",
        },
    },
    "hospital": {
        "id": "hospital",
        "label": "Hospital",
        "default_business_name": "CarePlus Multispeciality Hospital",
        "city": "Nagpur",
        "timings": "OPD Mon–Sat, 9:00 AM – 8:00 PM (Emergency 24×7)",
        "greeting": (
            "नमस्ते, {business_name} से बोल रही हूँ। बताइए, डॉक्टर अपॉइंटमेंट या "
            "किस विभाग के लिए मैं आपकी मदद कर सकती हूँ?"
        ),
        "greetings": {
            "hi-IN": (
                "नमस्ते, {business_name} से बोल रही हूँ। बताइए, डॉक्टर अपॉइंटमेंट "
                "या किस विभाग के लिए मैं आपकी मदद कर सकती हूँ?"
            ),
            "mr-IN": (
                "नमस्कार, मी {business_name} मधून बोलते आहे. सांगा, डॉक्टर "
                "अपॉइंटमेंट किंवा कोणत्या विभागासाठी मी तुमची मदत करू शकते?"
            ),
            "en-IN": (
                "Hello, you've reached {business_name}. How may I help you with a "
                "doctor appointment or department inquiry today?"
            ),
        },
        "services_and_pricing": [
            "General Physician / Specialist OPD Consultation: ₹400 – ₹1,000",
            "Preventive Health Checkup Packages: ₹1,500 – ₹6,500",
            "Diagnostic Lab Tests & Imaging (X-Ray / Ultrasound / CT): On-desk rate list",
            "24×7 Emergency & Cashless TPA Desk: Available (please confirm insurer details)",
        ],
        "qualification_questions": [
            "Aapko kis department ya specialist doctor se appointment chahiye?",
            "Kya yeh routine OPD visit hai ya urgent medical concern?",
            "Appointment ke liye aapko kaun sa din aur time slot suit karega?",
        ],
        "lead_fields": {
            "niche": "hospital",
            "business_name": "Active hospital name.",
            "name": "Patient's or caller's full name.",
            "phone": "Caller's phone number (empty string if not shared).",
            "requirement": "Department, specialist, health checkup, or diagnostic test needed.",
            "preferred_slot": "Preferred OPD appointment day and time.",
            "notes": "Urgency/symptoms note (non-diagnostic), doctor preference, or TPA/insurance query.",
        },
    },
    "software_agency": {
        "id": "software_agency",
        "label": "Software Agency",
        "default_business_name": "Software Pro Digital",
        "city": "Bengaluru",
        "timings": "Mon–Sat, 10:00 AM – 7:00 PM IST",
        "greeting": (
            "नमस्ते, {business_name} से बोल रही हूँ। बताइए, वेबसाइट, मोबाइल ऐप, "
            "या एआई ऑटोमेशन के लिए मैं आपकी कैसे मदद कर सकती हूँ?"
        ),
        "greetings": {
            "hi-IN": (
                "नमस्ते, {business_name} से बोल रही हूँ। बताइए, वेबसाइट, मोबाइल "
                "ऐप, या एआई ऑटोमेशन के लिए मैं आपकी कैसे मदद कर सकती हूँ?"
            ),
            "mr-IN": (
                "नमस्कार, मी {business_name} मधून बोलते आहे. सांगा, वेबसाइट, "
                "मोबाइल अ‍ॅप, किंवा एआय ऑटोमेशनसाठी मी तुमची कशी मदत करू शकते?"
            ),
            "en-IN": (
                "Hello, you've reached {business_name}. How can I help you with a "
                "website, mobile app, custom software, or AI automation project?"
            ),
        },
        "services_and_pricing": [
            "Business Website / Landing Page: ₹15,000 – ₹60,000",
            "Custom Web App / CRM / SaaS MVP: ₹75,000 – ₹4,50,000",
            "Mobile App Development (Android / iOS): ₹1,20,000 – ₹5,00,000",
            "AI Voice & WhatsApp Automation Setup: Custom quote after discovery call",
            "Discovery Call & Technical Scoping: Free",
        ],
        "qualification_questions": [
            "Aap website, mobile app, custom CRM, ya AI automation mein se kya build karwana chahte hain?",
            "Aapka rough budget range aur expected timeline kya hai?",
            "Free discovery call ke liye aapko kaun sa din aur time suit karega?",
        ],
        "lead_fields": {
            "niche": "software_agency",
            "business_name": "Active agency name.",
            "name": "Caller's full name.",
            "phone": "Caller's phone number (empty string if not shared).",
            "requirement": "Project type (e.g., Website, SaaS MVP, Mobile App, AI Automation, CRM).",
            "preferred_slot": "Preferred discovery call day and time.",
            "notes": "Company/industry, approximate budget, timeline, and key feature goals.",
        },
    },
    "general": {
        "id": "general",
        "label": "General",
        "default_business_name": "VoiceDesk Business Desk",
        "city": "India",
        "timings": "Mon–Sat, 10:00 AM – 7:00 PM",
        "greeting": (
            "नमस्ते, {business_name} से बोल रही हूँ। बताइए, आज मैं आपकी कैसे "
            "मदद कर सकती हूँ?"
        ),
        "greetings": {
            "hi-IN": (
                "नमस्ते, {business_name} से बोल रही हूँ। बताइए, आज मैं आपकी "
                "कैसे मदद कर सकती हूँ?"
            ),
            "mr-IN": (
                "नमस्कार, मी {business_name} मधून बोलते आहे. सांगा, आज मी तुमची "
                "कशी मदत करू शकते?"
            ),
            "en-IN": (
                "Hello, you've reached {business_name}. How may I assist you "
                "today?"
            ),
        },
        "services_and_pricing": [
            "Product & Service Inquiries: Shared based on your requirement",
            "Appointment / Callback Booking: Free scheduling with our team",
            "Custom Quotes: Confirmed by our team after understanding your requirement",
        ],
        "qualification_questions": [
            "Aap kis service ya jaankari ke baare mein pooch rahe hain?",
            "Kya koi specific requirement, location, ya urgency hai?",
            "Team callback ke liye aapko kaun sa din aur time suit karega?",
        ],
        "lead_fields": {
            "niche": "general",
            "business_name": "Active business name.",
            "name": "Caller's full name.",
            "phone": "Caller's phone number (empty string if not shared).",
            "requirement": "Summary of what the caller needs.",
            "preferred_slot": "Preferred callback or appointment day and time.",
            "notes": "Any additional context, city, budget, or timing constraints.",
        },
    },
}


def normalize_language(language: str | None = None) -> str:
    """Validate and normalize a language code to one of ``SUPPORTED_LANGUAGES``.

    Falls back to ``DEFAULT_LANGUAGE`` (``hi-IN``) when empty/omitted.
    Raises ``ValueError`` for unsupported non-empty codes.
    """
    raw = (language or "").strip()
    if not raw:
        return DEFAULT_LANGUAGE
    resolved = _LANGUAGE_LOOKUP.get(raw.lower())
    if resolved is None:
        valid = ", ".join(SUPPORTED_LANGUAGES.keys())
        raise ValueError(f"Unsupported language '{language}'. Valid options: {valid}")
    return resolved


def get_niche(niche_id: str | None = None) -> dict[str, Any]:
    """Return a niche profile by id; falls back to ``DEFAULT_NICHE_ID`` if empty.

    Raises ``ValueError`` when a non-empty unknown niche id is provided.
    """
    key = (niche_id or "").strip().lower() or DEFAULT_NICHE_ID
    key = _NICHE_ALIASES.get(key, key)
    niche = NICHES.get(key)
    if niche is None:
        valid = ", ".join(NICHES.keys())
        raise ValueError(f"Unknown niche '{niche_id}'. Valid options: {valid}")
    return niche


def resolve_business_name(
    niche_id: str | None = None,
    business_name: str | None = None,
) -> str:
    """Resolve the active business name, allowing live demo overrides."""
    niche = get_niche(niche_id)
    override = (business_name or "").strip()
    return override or niche["default_business_name"]


def format_greeting(
    niche_id: str | None = None,
    business_name: str | None = None,
    language: str | None = None,
) -> str:
    """Format the selected niche's greeting with the active business & language."""
    niche = get_niche(niche_id)
    lang = normalize_language(language)
    resolved = resolve_business_name(niche["id"], business_name)
    greetings = niche.get("greetings") or {}
    template = greetings.get(lang) or niche["greeting"]
    return template.format(business_name=resolved)


def list_niches(language: str | None = None) -> list[dict[str, Any]]:
    """Return lightweight niche metadata for ``GET /api/niches``."""
    lang = normalize_language(language)
    return [
        {
            "id": niche["id"],
            "label": niche["label"],
            "default_business_name": niche["default_business_name"],
            "greeting": format_greeting(
                niche["id"], niche["default_business_name"], lang
            ),
            "greetings": {
                code: format_greeting(
                    niche["id"], niche["default_business_name"], code
                )
                for code in SUPPORTED_LANGUAGES
            },
        }
        for niche in NICHES.values()
    ]


__all__ = [
    "DEFAULT_LANGUAGE",
    "DEFAULT_NICHE_ID",
    "NICHES",
    "SUPPORTED_LANGUAGES",
    "format_greeting",
    "get_niche",
    "list_niches",
    "normalize_language",
    "resolve_business_name",
]
