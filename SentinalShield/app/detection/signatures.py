import json
from pathlib import Path

RULE_FILE = Path("app/rules/rules.json")


class SignatureLoader:

    def __init__(self):
        self.rules = self.load_rules()

    def load_rules(self):
        with open(RULE_FILE, "r", encoding="utf-8") as file:
            return json.load(file)

    def get_rules(self):
        return self.rules