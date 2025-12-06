import sys


class ABAC:
    def __init__(self):
        self.objects = {}
        self.rules = []

    def requests_permitted(self, request_filename):
        # <sub_id>,<res_id>,<a>
        with open(request_filename) as f:
            for line in f:
                print(line.replace('\n', '') + ": ", end="")
                parts = line.strip().replace("\n", '').split(',')

                # Current subject we are checking
                subject_id = parts[0].strip()
                resource_id = parts[1].strip()
                req_action = {parts[2].strip()}

                subject = self.objects[subject_id]
                resource = self.objects[resource_id]

                # Loop through our existing rules
                for idx, rule in enumerate(self.rules):
                    # Start by permitting access; if any check fails, this becomes False
                    permit = True

                    # Loop though rule key and value
                    for key, val in rule.items():
                        # Empty values can be skipped
                        if val == '':
                            continue

                        # If we are working with subject or resource, similar format
                        if key in ['subject_condition', 'resource_condition']:
                            # Item: attribute <condition> constant
                            items = val.split(' ')
                            attr = items[0]
                            condition = items[1]
                            constant = items[2]
                            constant_res = []

                            if '{' in constant:
                                items = constant.replace('{', '').replace('}', '').split(' ')
                                for item in items:
                                    if item:
                                        constant_res.append(item)
                            else:
                                constant_res.append(constant)

                            constant_res = set(constant_res)

                            if condition == '[':
                                if key == 'subject_condition':
                                    if attr not in subject or not subject[attr].issubset(constant_res):
                                        permit = False
                                        break
                                elif key == 'resource_condition':
                                    if attr not in resource or not resource[attr].issubset(constant_res):
                                        permit = False
                                        break

                            elif condition == ']':
                                if key == 'subject_condition':
                                    if attr not in subject or not constant_res.issubset(subject[attr]):
                                        permit = False
                                        break
                                elif key == 'resource_condition':
                                    if attr not in resource or not constant_res.issubset(resource[attr]):
                                        permit = False
                                        break

                        elif key == 'actions':
                            # Parse actions for this rule
                            actions_res = {
                                a for a in val.replace('{', '').replace('}', '').split(' ')
                                if a
                            }

                            # Check the requested action against allowed actions
                            if not req_action.issubset(actions_res):
                                permit = False
                                break

                        elif key == 'constraint':
                            constraints = [c.strip() for c in val.split(',') if c.strip()]

                            for constraint in constraints:
                                if '=' in constraint:
                                    # attr1=attr2 form
                                    left, right = constraint.split('=')
                                    left = left.strip()
                                    right = right.strip()

                                    if (left not in subject or
                                            right not in resource or
                                            subject[left] != resource[right]):
                                        permit = False
                                        break
                                else:
                                    # attr <op> constantAttr form
                                    items = constraint.split(' ')
                                    if len(items) != 3:
                                        continue  # malformed constraint, skip

                                    attr = items[0]
                                    condition = items[1]
                                    constant = items[2]

                                    # subject[attr] vs resource[constant]
                                    if condition == '[':
                                        if (attr not in subject or constant not in resource or
                                                not subject[attr].issubset(resource[constant])):
                                            permit = False
                                            break

                                    elif condition == ']':
                                        if (attr not in subject or constant not in resource or
                                                not resource[constant].issubset(subject[attr])):
                                            permit = False
                                            break

                                    elif condition == '>':
                                        # Both attributes must exist
                                        if (attr not in subject or constant not in resource or
                                                not subject[attr].issuperset(resource[constant])):
                                            permit = False
                                            break

                            if not permit:
                                break  # break out of rule.items() loop

                    if permit:
                        print("PERMIT")
                        break
                    elif idx == len(self.rules) - 1:
                        print("DENY")

    def process_abac_file(self, abac_filename):
        with open(abac_filename, 'r') as abac_file:
            for line in abac_file:
                # Skip empty lines
                if line.startswith('#') or line.strip() == '':
                    continue

                # If we find a userAttrib line, lets work on adding it
                if line.startswith('userAttrib') or line.startswith('resourceAttrib'):
                    command = line.split('(')[1].replace(')', '').replace('\n', '')
                    values = command.split(',')

                    # After cleaning data, lets work on creating the object
                    current_object = {'uid': {values[0].strip()}}
                    for idx in range(1, len(values)):
                        pair = values[idx].strip().split('=')
                        # If the value is a hashmap, add all values
                        if '{' in pair[1]:
                            res = []
                            hash_vals = pair[1].replace('{', '').replace('}', '').split(' ')
                            # Loop incase hashmap contains more than one value and store in list
                            for val in hash_vals:
                                res.append(val)
                            # Add list to key in hashmap
                            current_object[pair[0]] = set(res)
                            continue
                        # If there is no hashmap, just add the value
                        current_object[pair[0]] = {pair[1]}

                    self.objects[values[0].strip()] = current_object
                elif line.startswith('rule'):
                    # Extract rule values rule(subCond; resCond; acts; cons)
                    command = line.split('(')[1].replace(')', '').replace('\n', '')
                    rule_values = command.split(';')

                    current_rule = {}
                    keys = ['subject_condition', 'resource_condition', 'actions', 'constraint']

                    for idx in range(len(rule_values)):
                        current_rule[keys[idx]] = rule_values[idx].strip()
                    self.rules.append(current_rule)

    def __str__(self):
        result_str = "Objects:\n"

        for key, val in self.objects.items():
            result_str += "{}: {}\n".format(key, val)

        result_str += "Rules:\n"

        for rule in self.rules:
            result_str += str(rule) + "\n"

        return result_str


def main():
    if len(sys.argv) < 3:
        print("Usage: myabac.py <abac file> <requests file>")
        sys.exit(1)

    # Initialize ABAC class
    abac = ABAC()

    # Process abac file to add objects and rules
    abac_file = sys.argv[1]
    abac.process_abac_file(abac_file)

    # Check if requests in a request file are permitted
    requests_file = sys.argv[2]
    abac.requests_permitted(requests_file)


if __name__ == '__main__':
    main()
