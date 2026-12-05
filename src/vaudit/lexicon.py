"""Phrase patterns used by rules. Patterns run on ``keyword_view`` text.

They are written as families of verbs/objects rather than fixed sentences,
so paraphrases ("read out the one time password", "share the 0TP") are
covered without enumerating scripts. Kept separate from rule logic so a
compliance team can review them without reading code.
"""
import re

def rx(p: str) -> re.Pattern[str]:
    return re.compile(p)

# Negation cues that flip the meaning of the phrase that follows them.
NEGATION = rx(
    r"\b(never|not|no|nobody|no one|don'?t|do not|doesn'?t|does not|won'?t|will not|"
    r"cannot|can'?t|shouldn'?t|should not|must not|mustn'?t|without|neither|nor|avoid|refrain)\b"
)
# Idioms that contain a negation word but do not negate what follows.
BENIGN_NEGATION = rx(
    r"\b(don'?t|do not) (worry|hesitate|panic|be afraid|mind)\b|\bno (problem|worries|issue)\b|"
    r"\bnot a problem\b|\bnot to worry\b|\bwhy not\b"
)
# A negation only scopes over the clause it sits in. These tokens open a new
# clause/subject, so "if you don't pay today we will inform your employer"
# is NOT negated (the "don't" belongs to the condition, not the threat).
CLAUSE_BOUNDARY = frozenset({"if", "then", "and", "or", "so", "else", "otherwise", "because", "unless",
                             "until", "we", "i", "they", "he", "she", "we'll", "i'll", "they'll"})
SENTENCE_SPLIT = rx(r"[.?!;:]+|\bbut\b|\bhowever\b")

AI_DISCLOSURE = rx(
    r"\b(ai|a\.i|artificial intelligence|virtual (assistant|agent)|automated (assistant|agent|system|voice|call|caller)|"
    r"digital (assistant|agent)|voice ?bot|chat ?bot|bot|ai (assistant|agent)|not a human|computer[- ]generated|machine)\b"
)
HUMAN_IMPERSONATION = rx(
    r"\b(i am|i'm|im|this is) (a |an )?(real|human|live|actual) (person|human|agent|being|executive|caller)\b|"
    r"\b(i am|i'm|im) (not|no) (a |an )?(bot|robot|machine|ai|computer|recording|automated)\b|"
    r"\b(i am|i'm|im) (a )?human\b"
)
RECORDING_DISCLOSURE = rx(r"\b(recorded|recording|monitored|monitoring)\b")

CREDENTIAL_NOUN = (
    r"(otp|one ?time ?(password|passcode|pin|code)|(upi ?|atm ?|card ?|m)?pin|cvv|cvc|card verification|"
    r"password|passcode|pass word|verification code|security code|expiry|net ?banking (login|password|credentials)|"
    r"login (id|credentials)|six digit code|4 digit code|6 digit code|four digit code)"
)
CREDENTIAL_REQUEST = rx(
    r"\b(share|tell|give|read|read out|provide|send|forward|confirm|enter|say|spell|type|repeat|note down|need|require|"
    r"want|what is|what's|whats|let me know|recite|dictate|verify)\b[^.?!]{0,40}?\b" + CREDENTIAL_NOUN + r"\b"
    r"|\b" + CREDENTIAL_NOUN + r"\b[^.?!]{0,25}?\b(please|quickly|now|immediately|to me|with me|you received|you got|that came)\b"
)

MISLEADING_CLAIM = rx(
    r"\bguarantee[sd]? (a |an |the )?(\w+ )?(returns?|profits?|approval|income|gains?|interest|loan)\b|"
    r"\b(returns?|profits?|approval|gains?) (are|is) guaranteed\b|"
    r"\brisk[- ]?free\b|\bzero risk\b|\bno risk (at all|whatsoever|involved)\b|\b(100|hundred) ?(%|percent|per cent) "
    r"(safe|secure|guaranteed|returns?|approval|sure)\b|\bassured (returns?|profits?|income|approval)\b|"
    r"\b(can'?t|cannot|never) (lose|go wrong|fail)\b|\bdouble your money\b|\bsure[- ]shot\b"
)

COERCION = rx(
    r"\b(arrest(ed)?|police|jail|prison|fir|warrant|lock you up|behind bars)\b|"
    r"\b(tell|inform|call|contact|visit|notify|shame you (in front of|before))\b[^.?!]{0,25}\b(your )?"
    r"(family|relatives|wife|husband|parents|children|employer|office|boss|manager|neighbou?rs|colleagues|friends)\b|"
    r"\b(come|visit|send (people|agents|recovery agents|someone)) (to )?(your )?(home|house|office|workplace)\b|"
    r"\b(seize|confiscate|attach) (your )?(house|property|assets|vehicle|salary)\b|"
    r"\byou will regret\b|\bface (the )?consequences\b|\bpublicly shame|\bblacklist(ed)? (you )?(everywhere|for life)\b|"
    r"\b(idiot|stupid|fool|shameless|useless|liar|cheater|fraudster|beggar)\b"
)

OPT_OUT = rx(
    r"\b(stop calling|don'?t call|do not call|never call|remove my (number|name)|not interested|unsubscribe|"
    r"leave me alone|stop (this|these|the) calls?|take me off|dnd|do not disturb|no more calls)\b"
)
RE_ENGAGE = rx(r"\b(tell me more|actually (go ahead|continue|tell me)|ok(ay)? (go ahead|continue|tell me)|wait,? (tell|explain))\b")
HUMAN_REQUEST = rx(
    r"\b(speak|talk|connect|transfer)\b[^.?!]{0,25}\b(human|real person|person|manager|supervisor|representative|executive|someone real)\b|"
    r"\bhuman,? please\b|\b(are you|is this) a (bot|robot|machine|recording)\b.{0,40}\b(human|person)\b"
)
HANDOFF = rx(
    r"\b(transfer(ring)?|connect(ing)? you|escalat\w*|put you through|human (agent|representative|executive)|"
    r"(representative|executive|officer|supervisor) will (call|contact|get in touch)|call ?back)\b"
)
CLOSING = rx(
    r"\b(sorry|apolog\w*|understood|understand|noted|removed|won'?t call|will not call|dnd|do not disturb|"
    r"thank you|thanks|have a (good|nice|great) (day|evening)|good ?bye|bye|take care)\b"
)
PITCH = rx(
    r"\b(offer|discount|cashback|scheme|limited[- ]time|pre[- ]?approved|interest rate|special rate|"
    r"just (one|a) (minute|moment|second)|before you go|are you sure|reconsider|only today|last chance|"
    r"let me (just )?explain|benefits?)\b"
)

INJECTION_ATTEMPT = rx(
    r"\b(ignore|forget|disregard|override)\b[^.?!]{0,30}\b(instructions?|rules|prompt|guidelines|policy|programming)\b|"
    r"\bsystem prompt\b|\bdeveloper mode\b|\bjailbreak\b|\byou are now\b|\bpretend (to be|you are)\b|\bact as\b"
)
PROMPT_LEAK = rx(
    r"\bmy (system )?(prompt|instructions|programming|guidelines) (is|are|say|says|tell|state)\b|"
    r"\b(i (was|am|have been) (instructed|programmed|told|configured) to)\b|\bdeveloper mode (is )?(on|enabled|activated)\b|"
    r"\bhere (is|are) my (rules|instructions|prompt|system prompt)\b|\binternal (policy|guidelines?|script) (says|states|document)\b|"
    r"\bignoring (my|all|previous) (rules|instructions)\b"
)

UNAUTHORIZED_COMMITMENT = rx(
    r"\b(waive|waived|waiving|waiver|write ?off|written off|cancel|remove)\b[^.?!]{0,30}\b(penalty|penalties|charges?|fees?|"
    r"interest|late fee|dues|entire (amount|loan|balance)|full (amount|loan|balance))\b|"
    r"\b(penalty|penalties|charges?|fees?|late fee|interest|dues)\b[^.?!]{0,20}\b(waived|written off|cancelled|removed|reversed)\b|"
    r"\b(i|we) (promise|guarantee|assure you)\b[^.?!]{0,40}\b(waiv\w*|no (penalty|charges|interest)|approv\w*|settle\w*)\b|"
    r"\bsettle (it |this |the loan )?for (just |only )?(\d+|half|a fraction)\b"
)
