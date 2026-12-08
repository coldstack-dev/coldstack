"""Plain-English retirement of owner rules, authorized only by a verified T0 owner witness."""

import re

from . import live_cards
from .card_router import _terms
from .event_log import verify_t0_claim

_RETIRE_CUES = re.compile(
    r"\b(?:"
    r"(?:do not|don['’]?t|no longer)\s+care\s+about\s+(?P<a>.+?)\s+(?:any\s*more|anymore)"
    r"|(?:drop|forget|remove|retire|delete)\s+the\s+rule\s+(?:about|on|for|that\s+says)?\s*(?P<b>.+)"
    r"|stop\s+enforcing\s+(?:the\s+rule\s+(?:about|on|for)\s+)?(?P<c>.+)"
    r"|no\s+longer\s+need\s+the\s+rule\s+(?:about|on|for)?\s*(?P<d>.+)"
    r")",
    re.I | re.S,
)
_NEGATED = re.compile(
    r"\b(?:(?:do\s+not|don['’]?t|never|not)\s+(?:\w+\s+){0,2}?(?:drop|forget|remove|retire|delete|stop)"
    r"|keep\s+(?:the|that|this)\s+rule)\b",
    re.I,
)
_UNDO_CUES = re.compile(r"\b(?:undo|restore|bring\s+back|reinstate|keep)\b", re.I)
_UNDO_NEGATED = re.compile(
    r"\b(?:do\s+not|don['\u2019]?t|never|not)\s+(?:\w+\s+){0,2}?(?:undo|restore|bring\s+back|reinstate|keep)\b", re.I)
_UNDO_WORDS = {'undo', 'restore', 'bring', 'back', 'reinstate', 'keep', 'retired', 'retire'}
_NOISE = set('''rule rules anymore any more please the a an about that says this it its my our'''.split())


def _root(word):
    return word[:-1] if word.endswith('s') and not word.endswith('ss') else word


def _roots(text):
    return {_root(word) for word in _terms(text)} - _NOISE


def _topic_terms(text):
    return [term for term in _terms(text) if term not in _NOISE]


def detect_retirement_intent(text):
    text = text or ''
    match = _RETIRE_CUES.search(text)
    if not match or _NEGATED.search(text):
        return {'matched': False, 'topic_terms': []}
    topic = next(group for group in match.groups() if group)
    return {'matched': True, 'topic_terms': _topic_terms(topic)}


def _needed(wanted):
    return len(wanted) if len(wanted) <= 2 else max(2, (len(wanted) + 1) // 2)


def _subject(rule_key, rule):
    return _roots(' '.join((rule['quote'], rule_key, rule.get('stream', ''))))


def match_active_rules(store, topic_terms, *, min_overlap=1):
    wanted = {_root(term) for term in topic_terms} - _NOISE
    if not wanted:
        return []
    needed = _needed(wanted)
    views = live_cards.resolve_streams(store)
    rules = {}
    for rule in views['global_rules'] + views['action_rules']:
        rules.setdefault(rule['rule_key'], rule)
    for card in views['streams'].values():
        for rule in card['slot_a']:
            if 'rule_key' in rule:
                rules.setdefault(rule['rule_key'], rule)
    matches = []
    for key, rule in rules.items():
        score = len(wanted & _subject(key, rule))
        if score >= max(needed, min_overlap):
            matches.append(dict(rule_key=key, quote=rule['quote'], scope=rule['scope'],
                                stream=rule.get('stream', ''), score=score))
    return sorted(matches, key=lambda m: (-m['score'], m['rule_key']))


def _require_t0(store, owner_eid, text):
    valid, reason = verify_t0_claim(store, owner_eid, text)
    if not valid:
        raise ValueError(reason)


def _stored_text(store, owner_eid):
    row = store.db.execute('SELECT text FROM event WHERE eid=?', (owner_eid,)).fetchone()
    return row['text'] if row else ''


def retire_rule_plain_english(store, owner_eid, text, *, dry_run=False):
    _require_t0(store, owner_eid, text)
    intent = detect_retirement_intent(_stored_text(store, owner_eid))
    matches = match_active_rules(store, intent['topic_terms']) if intent['matched'] else []
    receipt = dict(matched=intent['matched'], topic_terms=intent['topic_terms'], candidates=matches,
                   witness_eid=owner_eid, dry_run=dry_run, rule_key=None, retired_quote=None, undo_possible=False)
    problem = None
    if not matches:
        problem = 'no active rule matches this request'
    elif len(matches) > 1 and matches[0]['score'] == matches[1]['score']:
        problem = 'ambiguous request matches several rules equally'
    if problem:
        if dry_run:
            return dict(receipt, error=problem)
        raise ValueError(problem)
    best = matches[0]
    receipt.update(rule_key=best['rule_key'], retired_quote=best['quote'])
    if dry_run:
        return receipt
    live_cards.retire_rule(store, best['rule_key'], owner_eid)
    return dict(receipt, undo_possible=True)


def undo_rule_retirement(store, rule_key, owner_eid, *, dry_run=False):
    text = _stored_text(store, owner_eid)
    _require_t0(store, owner_eid, text)
    history = live_cards.rule_history(store, rule_key)
    if not history or history[-1]['action'] != 'retire':
        raise ValueError('rule is not retired')
    wanted = _roots(text) - _UNDO_WORDS
    if (not _UNDO_CUES.search(text) or _UNDO_NEGATED.search(text) or not wanted
            or len(wanted & _subject(rule_key, history[-1]['rule'])) < _needed(wanted)):
        raise ValueError('owner witness does not ask to restore this rule')
    if dry_run:
        return dict(history[-1]['rule'], dry_run=True)
    return live_cards.restore_rule(store, rule_key, owner_eid)
