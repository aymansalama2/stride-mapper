# STRIDE Mapper

Lightweight threat-modeling starter that turns a small JSON data-flow model into a STRIDE review checklist.

## Run

~~~powershell
python -m unittest discover -s .
python stride_mapper.py model.json --markdown threat-model.md
~~~

The output is a starting point for a human review, not a claim that the model is complete. The project never discovers assets, probes networks, or exploits components.

## Model

Describe components with id, name, type, and trust_zone, then add flows with from, to, and data. Cross-zone flows receive additional tampering, information-disclosure, and denial-of-service prompts.

## License

MIT
