"""Report strings. --lang ar gives a right-to-left Arabic report. Site names, URLs and the technical
'why' text from the checks stay in English (they are data, not interface text)."""

STR = {
    "en": {
        "dir": "ltr", "lang": "en",
        "title": "OSINT report", "type": "Type", "started": "Started",
        "confirmed": "Confirmed", "possible": "Possible", "flagged": "Flagged/skipped",
        "flagged_h": "Flagged / skipped: errors, captchas, blocks, rejected",
        "not_counted": "These were NOT counted as matches.",
        "none": "None.", "site": "Site", "score": "Score", "link": "Link", "why": "Why",
        "wrong": "Wrong?", "wrong_hint": "Mark as wrong:",
        "leads_h": "Leads (unverified pointers found in profile data)", "num": "#", "value": "Value",
        "found_on": "Found on", "search_it": "Search it",
        "same_h": "Likely the same person", "same_note": "Confirmed profiles that share evidence. This is a pointer, not proof.",
        "strong": "strong evidence", "weak": "weak evidence (name only)", "evidence": "Shared evidence",
        "diff_h": "Changes since", "new": "New", "gone": "Gone", "changed": "Changed", "no_change": "No changes.",
        "raw_h": "PhoneInfoga raw output",
        "google_h": "Google account", "google_note": "From GHunt with your own session file. GHunt 2.3.x cannot return the account name. Photo value = perceptual average-hash. Unofficial: it can break when Google changes.",
        "g_gaia": "Gaia ID", "g_edit": "Last profile edit", "g_photo": "Profile photo", "g_types": "User types", "g_services": "Activated services",
        "g_ws": "Workspace customer", "g_games": "Play Games", "g_maps": "Maps", "g_cal": "Public calendar", "g_reviews": "Maps reviews (up to 10)",
        "legend": "Score 0-100 = weight of passed checks. Confirmed = re-checked with a second request and passed content checks. Possible = could not fully verify. Public data only; use responsibly and lawfully.",
    },
    "ar": {
        "dir": "rtl", "lang": "ar",
        "title": "تقرير OSINT", "type": "النوع", "started": "بدأ في",
        "confirmed": "مؤكد", "possible": "محتمل", "flagged": "مستبعد/متخطى",
        "flagged_h": "مستبعد / متخطى: أخطاء، كابتشا، حظر، مرفوض",
        "not_counted": "هذه النتائج لم تُحسب كتطابقات.",
        "none": "لا يوجد.", "site": "الموقع", "score": "الدرجة", "link": "الرابط", "why": "السبب",
        "wrong": "خطأ؟", "wrong_hint": "تعليم كنتيجة خاطئة:",
        "leads_h": "خيوط للبحث (مؤشرات غير مؤكدة من بيانات الحسابات)", "num": "#", "value": "القيمة",
        "found_on": "وُجدت في", "search_it": "ابحث عنها",
        "same_h": "غالبًا نفس الشخص", "same_note": "حسابات مؤكدة تتشارك أدلة. هذا مؤشر وليس إثباتًا.",
        "strong": "دليل قوي", "weak": "دليل ضعيف (الاسم فقط)", "evidence": "الأدلة المشتركة",
        "diff_h": "التغييرات منذ", "new": "جديد", "gone": "اختفى", "changed": "تغيّر", "no_change": "لا توجد تغييرات.",
        "raw_h": "مخرجات PhoneInfoga الخام",
        "google_h": "حساب جوجل", "google_note": "من GHunt بملف الجلسة الخاص بك. GHunt 2.3.x لا يستطيع إرجاع اسم الحساب. قيمة الصورة = بصمة متوسطة (average-hash). أداة غير رسمية وقد تتعطل عند تغيير جوجل.",
        "g_gaia": "معرّف Gaia", "g_edit": "آخر تعديل للملف الشخصي", "g_photo": "صورة الملف الشخصي", "g_types": "أنواع المستخدم", "g_services": "الخدمات المفعّلة",
        "g_ws": "عميل Workspace", "g_games": "Play Games", "g_maps": "الخرائط", "g_cal": "تقويم عام", "g_reviews": "مراجعات الخرائط (حتى 10)",
        "legend": "الدرجة من 0 إلى 100 = وزن الفحوصات التي نجحت. مؤكد = أُعيد فحصه بطلب ثانٍ ونجح في فحوصات المحتوى. محتمل = تعذّر التحقق الكامل. بيانات عامة فقط؛ استخدمها بمسؤولية وبشكل قانوني.",
    },
}


def tr(lang):
    return STR.get(lang, STR["en"])
