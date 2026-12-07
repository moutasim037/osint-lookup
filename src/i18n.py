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
        "legend": "الدرجة من 0 إلى 100 = وزن الفحوصات التي نجحت. مؤكد = أُعيد فحصه بطلب ثانٍ ونجح في فحوصات المحتوى. محتمل = تعذّر التحقق الكامل. بيانات عامة فقط؛ استخدمها بمسؤولية وبشكل قانوني.",
    },
}


def tr(lang):
    return STR.get(lang, STR["en"])
