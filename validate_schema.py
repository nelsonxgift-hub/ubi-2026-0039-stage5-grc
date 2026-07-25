import json, jsonschema
schema = json.load(open('project/schemas/control-state.schema.json'))
data = json.load(open('project/input/control-state.json'))
jsonschema.validate(instance=data, schema=schema)
print('VALID: control-state.json conforms to control-state.schema.json')

