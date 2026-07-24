from app.detection.signatures import SignatureLoader

loader = SignatureLoader()


class AttackDetector:

    def __init__(self):
        self.rules = loader.get_rules()

    def detect(self, payload: str):

        payload = payload.lower()

        for attack, signatures in self.rules.items():

            for signature in signatures:

                if signature.lower() in payload:

                    return {
                        "detected": True,
                        "attack": attack,
                        "signature": signature,
                        "severity": "High"
                    }

        return {
            "detected": False,
            "attack": None,
            "signature": None,
            "severity": "Safe"
        }