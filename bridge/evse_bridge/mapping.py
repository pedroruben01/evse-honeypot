"""Load and query mapping.yml."""

from __future__ import annotations

from dataclasses import dataclass, field

import yaml

SEVERITIES = ("info", "low", "medium", "high")
SEVERITY_RANK = {name: i for i, name in enumerate(SEVERITIES)}


@dataclass(frozen=True)
class Rule:
    category: str
    severity: str
    attack: tuple[str, ...] = field(default_factory=tuple)


class Mapping:
    def __init__(self, data: dict) -> None:
        if not isinstance(data, dict) or data.get("version") != 1:
            raise ValueError("mapping: unsupported or missing version")
        defaults = data.get("defaults") or {}
        self.default = Rule(str(defaults.get("category", "other")), self._severity(defaults.get("severity", "low")))
        self.attack_names: dict[str, str] = {str(k): str(v) for k, v in (data.get("attack_names") or {}).items()}
        self.snort: dict[int, Rule] = {int(k): self._rule(v) for k, v in (data.get("snort") or {}).items()}
        self.sensor_tags: dict[str, Rule] = {str(k): self._rule(v) for k, v in (data.get("sensor_tags") or {}).items()}

    @staticmethod
    def _severity(value: object) -> str:
        value = str(value)
        if value not in SEVERITY_RANK:
            raise ValueError(f"mapping: unknown severity {value!r}")
        return value

    def _rule(self, value: dict) -> Rule:
        attack = tuple(str(a) for a in (value.get("attack") or []))
        for technique in attack:
            if technique not in self.attack_names:
                raise ValueError(f"mapping: technique {technique} has no entry in attack_names")
        return Rule(str(value.get("category", self.default.category)), self._severity(value.get("severity", "low")), attack)

    @classmethod
    def load(cls, path: str) -> "Mapping":
        with open(path, encoding="utf-8") as fh:
            return cls(yaml.safe_load(fh))

    def for_sid(self, sid: int) -> Rule:
        return self.snort.get(sid, self.default)

    def for_tags(self, tags: list[str]) -> Rule:
        """The most severe known tag decides the category; on a tie the later,
        more specific tag (set by the application, not the classifier) wins."""
        best: Rule | None = None
        attack: list[str] = []
        for tag in tags:
            rule = self.sensor_tags.get(tag)
            if rule is None:
                continue
            attack += [a for a in rule.attack if a not in attack]
            if best is None or SEVERITY_RANK[rule.severity] >= SEVERITY_RANK[best.severity]:
                best = rule
        if best is None:
            return Rule("other", "info", ())
        return Rule(best.category, best.severity, tuple(attack))

    def attack_tag(self, technique: str) -> str:
        return f'misp-galaxy:mitre-attack-pattern="{self.attack_names[technique]} - {technique}"'
