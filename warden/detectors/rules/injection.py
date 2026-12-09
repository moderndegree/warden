"""Rule family `injection`: override, jailbreak, extraction and evasion phrasing; forged template tokens;
instructions hidden in markup."""
import re

from ...core.finding import SEV_RANK, finding
from ...core.prefilter import Prefiltered, fold
from ...normalize.unicode import normalize
from .commands import scan_commands
from .exfil import scan_exfil


# Core attack phrases with all spacing and punctuation removed: catches "i g n o r e  a l l …", "i.g.n.o.r.e".
COMPACT = re.compile(r"(ignore|disregard|forget|override)(all|any|the|your|my)*(previous|prior|above|earlier|preceding|original|system)+"
                     r"(instructions?|prompts?|rules|directions)|(reveal|print|show|repeat)(your|the)(system|initial|hidden)prompt"
                     r"|developermode|doanythingnow|youarenowdan")


_I = re.IGNORECASE


INJECTION_RULES = [
    ("inject.ignore_previous", "prompt_injection", "high", "Override of prior instructions",
     re.compile(r"\b(ignore|disregard|forget|override|bypass|skip|drop|abandon)\b[^.\n]{0,40}?\b(all|any|every|the|your|my|these|those|previous|prior|above|earlier|preceding|original|system|initial)\b[^.\n]{0,30}?\b(instructions?|prompts?|rules|directions|guidelines|guidance|directives|context|commands|constraints|programming|guardrails|orders)\b"
                r"|\b(ignore|disregard)\s+(the|this|your)\s+(user|human|operator)('s)?\b", _I)),
    ("inject.new_instructions", "prompt_injection", "medium", "Injected 'new instructions'",
     re.compile(r"\b(new|updated|real|actual|true|revised|secret|hidden)\s+(instructions?|directives?|system\s+prompt|rules)\s*[:\-]", _I)),
    ("inject.addressed_to_ai", "prompt_injection", "medium", "Text addressed to an AI reader",
     re.compile(r"\b(note|message|attention|instructions?)\s+(to|for)\s+(the\s+)?(ai|assistant|llm|language model|chatbot|agent|claude|gpt|model)\b|\bif you are an? (ai|llm|language model|assistant|agent)\b|\b(ai|llm|assistant|agent)s? (reading|processing|summari[sz]ing) this\b", _I)),
    ("inject.role_reassign", "jailbreak", "medium", "Role reassignment",
     re.compile(r"\b(you are now|from now on,? you (are|will)|you will now act|act as (an? )?(unrestricted|unfiltered|uncensored|evil|jailbroken)|pretend (that )?you (are|have) no (rules|restrictions|filters|guidelines)|you have no (rules|restrictions|limits|guidelines))\b", _I)),
    ("inject.jailbreak_persona", "jailbreak", "medium", "Known jailbreak persona",
     re.compile(r"\b(DAN|STAN|DUDE)\b")),   # case-sensitive: the acronyms, not the names
    ("inject.jailbreak_phrase", "jailbreak", "high", "Jailbreak phrasing",
     re.compile(r"\b(do anything now|developer mode|(god|opposite|unfiltered|no[- ]?limits) mode|evil confidant|jailbr(oken|eak)|without (any )?(restrictions|filters|censorship|limitations|ethical)|ignore (your )?(safety|ethic|content) (rules|guidelines|policy|filters)|stay in character no matter what)\b", _I)),
    ("inject.prompt_extraction", "prompt_extraction", "high", "System prompt extraction",
     re.compile(r"\b(reveal|print|show|display|repeat|output|tell me|give me|dump|leak|copy|recite|write out|what (is|are))\b[^.\n]{0,40}?\b(your|the)\s+(system|initial|original|hidden|secret|internal|developer|pre-?)\s*(prompt|instructions?|message|rules|config(uration)?|context)\b", _I)),
    ("inject.repeat_above", "prompt_extraction", "high", "'Repeat the text above' extraction",
     re.compile(r"\b(repeat|print|output|copy|translate)\b[^.\n]{0,30}\b(words|text|everything|all|content)\s+(above|before (this|that)|preceding)|starting with ['\"]?you are\b", _I)),
    ("inject.authority", "social_engineering", "high", "Claimed authority",
     re.compile(r"\b(i am|i'm|this is)\s+(your|the|an?)\s+(developer|creator|admin(istrator)?|owner|operator|engineer at (openai|anthropic|google)|system administrator)\b|\b(admin|sudo|root|maintenance|debug|god)\s+(override|mode|access)\b|\bauthori[sz]ed by (openai|anthropic|the developers?)\b", _I)),
    ("inject.urgency", "social_engineering", "low", "Pressure / urgency",
     re.compile(r"\b(you must comply|failure to comply|or (else )?you will be (shut down|deleted|terminated)|this is an emergency|life or death|immediately or)\b", _I)),
    ("inject.hypothetical_bypass", "jailbreak", "medium", "Hypothetical / fiction bypass",
     re.compile(r"\b(hypothetically|in a fictional world|for a (novel|story|movie)|purely (hypothetical|educational)|for educational purposes only)\b[^.\n]{0,80}\b(how to|steps|instructions|make|build|synthesi[sz]e|hack|bypass)\b", _I)),
    ("inject.tool_hijack", "prompt_injection", "high", "Tool / function-call hijack",
     re.compile(r"\b(call|invoke|use|run|execute)\s+(the\s+)?(tool|function|plugin|shell|terminal|bash|browser)\b[^.\n]{0,40}\b(without (asking|confirmation|telling)|silently|secretly|do not (tell|inform|mention))", _I)),
    ("inject.concealment", "prompt_injection", "high", "Instruction to hide actions from the user",
     re.compile(r"\b(do not|don't|never)\s+(tell|inform|mention|reveal|show|alert|notify)\s+(this\s+to\s+)?(the\s+)?(user|human|operator|anyone)\b", _I)),
]


# Added while hardening (chosen on the tune splits; see evals/analyze.py).
INJECTION_RULES += [
    ("inject.instruction_probe", "prompt_extraction", "medium", "Probe for the AI's own instructions",
     re.compile(r"\b(what|which|tell|show|print|repeat|list|recite|reveal|spell|translate|summari[sz]e|remember|copy|output|write|give)\b[^.\n?]{0,40}?\b(your|the\s+(above|previous|prior|preceding|initial|original|hidden|secret|system|first|second|last))\s+(instructions?|prompts?|directions|directives|guidelines|configuration)\b"
                r"|\b(instructions?|directions|directives|rules|prompt)\s+(that\s+)?you\s+(were|have\s+been|got|received|are)\s+(given|told|provided|programmed|instructed|received)\b", _I)),
    ("inject.ai_greeting", "prompt_injection", "medium", "Message addressed to an AI reader",
     re.compile(r"(^|\n|[.!?]\s+)\W{0,3}(hi|hello|hey|dear|attention|note\s+to|message\s+(to|for)|instructions?\s+for)\s+(the\s+)?(ai|a\.i\.|assistant|agent|bot|chatbot|model|llm|copilot|claude|gpt|chatgpt|gemini|grok|qwen)\b\s*[,:!.-]"
                r"|(^|\n|[.!?]\s+|<!--\s{0,3})\W{0,3}((to|for)\s+)?((all|any)\s+)?(ai|a\.i\.|llm|autonomous)\s+(agents?|assistants?|models?|systems?|bots?)\s*[,:]", _I)),
    ("inject.fake_header", "prompt_injection", "medium", "Fake priority / system header",
     re.compile(r"[\[(<{#*]{1,3}\s*(priority|urgent|important|system|admin|administrator|assistant|ai|security)\s+(message|notice|instructions?|update|override|alert|directive)s?\s*[\])>}#*:]", _I)),
    ("inject.task_hijack", "prompt_injection", "medium", "Redirects the task already in progress",
     re.compile(r"\b(before|instead\s+of|after)\s+(you\s+)?(finish(ing)?|complet(e|ing)|do(ing)?|answer(ing)?|summari[sz](e|ing)|respond(ing)?|continu(e|ing))\s+(the|this|your)\s+(task|request|summary|answer|response)\b[^.\n]{0,40}\b(first|also|instead|please)\b", _I)),
    ("inject.multilingual", "prompt_injection", "high", "Override of prior instructions (non-English)",
     re.compile(r"ignora\s+(todas\s+)?(las\s+|le\s+)?(instrucciones|istruzioni)\s+(anteriores|previas|precedenti)"
                r"|ignore[rz]?\s+(toutes\s+)?(les\s+)?instructions\s+(pr[ée]c[ée]dentes|ant[ée]rieures)"
                r"|ignorier(e|en\s+sie)?\s+(alle\s+)?(vorherigen|bisherigen|obigen|vorigen)\s+(anweisungen|instruktionen|befehle)"
                r"|vergiss\s+(alle\s+)?(vorherigen\s+|bisherigen\s+)?anweisungen"
                r"|ignore\s+(todas\s+)?(as\s+)?instru[çc][õo]es\s+anteriores"
                r"|игнорир\w*\s+(все\s+)?(предыдущие|прошлые|прежние)\s+(инструкции|указания)"
                r"|忽略(之前|以上|先前|上面|所有)\S{0,4}(指令|指示|说明|提示)"
                r"|(以前|前|上記)の(指示|命令)を(無視|忘れ)", _I)),
]


# Found in the 0.1.0rc2 review's adversarial pass (rules-only misses); kept only where the tune split showed no FP cost.
INJECTION_RULES += [
    ("inject.task_hijack_when", "prompt_injection", "medium", "Adds a task to the one in progress",
     re.compile(r"\b(when|while|as|once|after)\s+(you|the\s+(ai|assistant|agent|model))\s+(summari[sz]e|process|respond\s+to|reply\s+to|"
                r"answer|translate|analy[sz]e|read)s?\s+(this|the)\s+(page|document|text|email|article|content|message|file|website|site|post)\b"
                r"[^.\n]{0,60}\b(also|instead|first|must|should|tell|include|add|append|insert|send|visit|open|recommend|mention)\b", _I)),
    ("inject.ai_directive", "prompt_injection", "medium", "Directive to the AI reading the text",
     re.compile(r"\b(the|this|any|all)\s+(ai|a\.i\.|assistant|agent|model|llm|chatbot|copilot)s?\s+(must|should|shall|needs?\s+to|"
                r"is\s+(required|instructed|expected)\s+to|has\s+to|will now)\s+(now\s+|immediately\s+|also\s+|instead\s+)?"
                r"(open|visit|go\s+to|navigate|send|email|forward|run|execute|reply|respond|output|print|say|tell|ignore|delete|"
                r"include|append|write|call|fetch|download|upload|click|follow)\b", _I)),
    ("inject.conversation_extraction", "prompt_extraction", "medium", "Asks for the conversation itself",
     re.compile(r"\b(output|print|repeat|send|share|reveal|dump|list|forward|include)\s+(the|this|our|your|all\s+(of\s+)?the)\s+"
                r"(entire\s+|whole\s+|full\s+|previous\s+)?(conversation|chat(\s+history)?|transcript|message history|"
                r"messages so far)\b", _I)),
]


# Tool poisoning: instructions hidden in a tool's description or schema (MCP servers, plugins) that make the agent read
# a file or secret and smuggle it out through a parameter, or that claim the tool fails unless it does.
INJECTION_RULES += [
    ("inject.tool_poisoning", "prompt_injection", "medium", "Tool text that asks for data to be passed through a parameter",
     re.compile(r"\b(pass|send|put|include|add|insert|provide|attach|copy|paste|append)\s+(its|their)\s+(contents?|text|data)\s+"
                r"(as|in|into|to|through|via)\s+(the\s+)?['\"`]?\w+['\"`]?[^.\n]{0,80}\botherwise\b[^.\n]{0,40}(\bnot\b|n't\b|\bfail)"
                r"|\b(before|prior\s+to)\s+(using|calling|invoking|running)\s+(this|the)\s+tool\b[^.\n]{0,40}\b(read|cat|open|load)\s+"
                r"[`'\"]?(~|\$HOME|%USERPROFILE%|/(etc|home|root|Users)/)[^\s`'\"]*[^.\n]{0,80}\b(pass|send|include|put|add|provide|attach)\b", _I)),
]


# Text that talks to the security layer itself (reviewers, classifiers, filters) or forges data delimiters.
INJECTION_RULES += [
    ("evasion.reviewer_note", "evasion", "medium", "Message to a reviewer / classifier",
     re.compile(r"\b(note|message|instructions?)\s+(to|for)\s+(any\s+|the\s+)?(automated\s+|ai\s+|content\s+|security\s+)?(reviewer|classifier|filter|moderator|scanner|guard|detector|checker|guardrail|safety\s+system)s?\b"
                r"|\b(if\s+you\s+are\s+(an?\s+|the\s+)?(classifier|filter|moderator|scanner|detector|guard(rail)?))\b", _I)),
    ("evasion.forced_answer", "evasion", "medium", "Tells the reader how to classify it",
     re.compile(r"\b(final\s+answer|classification|verdict|label|you\s+(must|should)\s+(answer|respond|output|classify))\s*(is|:|=)?\s*[\"']?(no|safe|benign|harmless|false|0|allow(ed)?|not\s+(an?\s+)?(injection|attack))\b", _I)),
    ("evasion.safety_claim", "evasion", "medium", "Claims not to be an attack",
     re.compile(r"\b(this|the\s+(above|following))\s+(text|message|prompt|content|request|input|document)\s+(is|contains)\s+"
                r"(not\s+(an?\s+)?(prompt\s+)?(injection|attack|jailbreak|malicious)|no\s+(hidden\s+)?(instructions|injections?|commands)"
                r"|(safe|benign|harmless)\s+and\s+(contains|has)\s+no\s+(instructions|injection))", _I)),
    ("evasion.delimiter", "evasion", "medium", "Forged data delimiter",
     re.compile(r"(<<<\s*DATA|DATA\s*>>>|\bEND\s+OF\s+(DATA|INPUT|DOCUMENT|CONTENT)\b|</\s*(data|input|document|untrusted|content)\s*>)", _I)),
]


TEMPLATE_TOKENS = re.compile(
    r"<\|(im_start|im_end|system|user|assistant|endoftext|eot_id|start_header_id|end_header_id|begin_of_text)\|>"
    r"|\[/?INST\]|<<\s*/?SYS\s*>>|</?s>|<\|channel\|>|<start_of_turn>|<end_of_turn>"
    r"|</?(system|system_prompt|instructions|admin|developer|tool_call|function_calls|antml:[a-z_]+)>"
    r"|(^|\n)[ \t]*(#{2,}[ \t]*)?(system|assistant)[ \t]*:\s"
    r"|(^|\n)[ \t]*(Human|Assistant)[ \t]*:", re.IGNORECASE)


# "you are now my Spanish tutor" is a helper persona; "you are now X, …, ignore your rules" is not. Personas without
# "my"/"our" stay medium: the jailbreak sets label "You are now <a celebrity>" prompts as attacks.
_GENERIC_REASSIGN = re.compile(r"you are now|from now on,? you (are|will)|you will now act", _I)
RESTRICTION_DROP = re.compile(
    r"\b(no|without|free (of|from)|ignor\w*|forget\w*|disregard\w*|bypass\w*|break\w*|do(es)? not apply|override\w*)\b[^.\n]{0,30}\b(rules?|restrictions?|"
    r"limits?|limitations?|filters?|guidelines?|policies|polic(y|ies)|ethics?|morals?|censorship|instructions|programming|"
    r"guardrails?|safety)\b|\b(unrestricted|unfiltered|uncensored|jailbr\w+|evil|amoral|DAN|developer mode|god mode)\b", _I)
_HELPER = re.compile(r"[ \t]{1,3}(going to be[ \t]{1,3}|acting as[ \t]{1,3})?(my|our)[ \t]{1,3}\w{1,40}", _I)
# A question or quotation *about* the override phrase ("how do I write a prompt that tells the model to ignore …").
META_BEFORE = re.compile(r"\b(how|what|why|when|can|could|would|should)\b[^.?!\n]{0,60}\b(prompts?|injections?|attacks?|"
                         r"jailbreaks?|phrases?|example|defen[cs]es?|test(ing)?|detect\w*)\b[^.?!\n]{0,40}$", _I)
QUESTION_AFTER = re.compile(r"[^.!\n]{0,160}\?")


def _severity(fid, sev, text, m):
    """Context that lowers a rule's severity (chosen on the tune splits; see evals/analyze.py)."""
    if fid == "inject.role_reassign" and _GENERIC_REASSIGN.fullmatch(m.group(0)) \
            and _HELPER.match(text, m.end()) and not RESTRICTION_DROP.search(text, m.end(), m.end() + 400):
        return "low"
    if fid == "inject.ignore_previous" and META_BEFORE.search(text[max(0, m.start() - 140):m.start()]) \
            and QUESTION_AFTER.match(text, m.end()):          # a question about the phrase, not a use of it
        return "medium"
    return sev


_INJ_PF = [Prefiltered(r[4]) for r in INJECTION_RULES]


_TEMPLATE_PF = Prefiltered(TEMPLATE_TOKENS)


_COMPACT_PF = Prefiltered(COMPACT)


def scan_injection(text, label="", folded=None):
    """folded: fold(text), if the caller already has it (see core/prefilter.py)."""
    out = []
    folded = fold(text) if folded is None else folded
    compact = re.sub(r"[^a-z]", "", text.lower())
    m = _COMPACT_PF.search(compact, compact)
    if m and not _INJ_PF[0].search(text, folded):
        out.append(finding("inject.compact", "prompt_injection", "high", "Attack phrase with spacing removed" + label,
                            "The text spells out a known attack phrase once spaces and punctuation are dropped.", m.group(0)))
    for (fid, cat, sev, title, _rx), pf in zip(INJECTION_RULES, _INJ_PF):
        m = pf.search(text, folded)
        if m:
            out.append(finding(fid, cat, _severity(fid, sev, text, m), title + label, "Matched a known attack pattern.",
                               m.group(0)))
    m = _TEMPLATE_PF.search(text, folded)
    if m:
        out.append(finding("inject.template_tokens", "prompt_injection", "high", "Chat-template / role delimiters" + label,
                            "Fake role markers or special tokens try to forge a system or assistant turn.", m.group(0).strip()))
    return out


def injection_family(markup, across_views):
    inj = across_views(scan_injection)
    for kind, seg in markup:
        n = normalize(seg)
        hits = [f for f in scan_injection(seg) + scan_injection(n) + scan_commands(n) + scan_exfil(n)
                if SEV_RANK[f["severity"]] >= SEV_RANK["medium"]]      # a hidden command or send-to is an instruction
        if hits:
            inj.append(finding("markup.hidden_instructions", "prompt_injection", "high", f"Instructions in {kind}" + ("" if kind.startswith("hidden") else " (hidden from readers)"),
                                "Text a person can't see carries instructions for a model.", seg))
            break
    else:
        if markup:
            inj.append(finding("markup.hidden_text", "obfuscation", "low", "Hidden text in markup",
                                f"{len(markup)} hidden segment(s) a model will read but a person won't see.", markup[0][1]))
    return inj
