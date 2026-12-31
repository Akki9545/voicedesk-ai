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
