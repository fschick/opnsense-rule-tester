<?php

namespace OPNsense\RuleTester\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\Firewall\Alias;
use OPNsense\Firewall\Filter;

class ServiceController extends ApiControllerBase
{
    private const PROTOCOLS_WITH_PORT = ['tcp', 'udp', 'tcp+udp'];
    private const PROTOCOLS_WITHOUT_PORT = ['icmp', 'esp', 'gre'];

    /**
     * @return array the choices for the fields of the form
     */
    public function optionsAction()
    {
        return [
            'interfaces' => $this->interfaces(),
            'rules' => array_values($this->rules()),
            'aliases' => $this->aliases(),
        ];
    }

    /**
     * Networks and ranges are left out, they can't be tested as such. Nested aliases are left out on purpose:
     * the same host would be listed again for each group.
     * @return array the single addresses, host names and ports in aliases, aliases with one entry first
     */
    private function aliases()
    {
        $aliases = iterator_to_array((new Alias())->aliases->alias->iterateItems());
        $names = array_map(fn($alias) => (string)$alias->name, $aliases);
        $result = ['address' => [], 'port' => []];
        foreach ($aliases as $alias) {
            $kind = ['host' => 'address', 'port' => 'port'][(string)$alias->type] ?? null;
            if ($kind === null) {
                continue;
            }
            $values = preg_split('/\s+/', (string)$alias->content, -1, PREG_SPLIT_NO_EMPTY);
            foreach (array_diff($values, $names) as $value) {
                $isValid = $kind === 'port'
                    ? $this->isPort($value)
                    : $this->isAddress($value) || $this->isHostName($value);
                if ($isValid) {
                    $result[$kind][] = [
                        'name' => (string)$alias->name,
                        'description' => (string)$alias->description,
                        'value' => $value,
                        'single' => count($values) === 1,
                    ];
                }
            }
        }
        foreach ($result as &$entries) {
            usort($entries, fn($a, $b) => $b['single'] <=> $a['single'] ?: strnatcasecmp($a['name'], $b['name']));
        }
        return $result;
    }

    private function isAddress($value)
    {
        return filter_var($value, FILTER_VALIDATE_IP) !== false;
    }

    private function isHostName($value)
    {
        // The resolver reads a number at the end as an incomplete address: "10.1" is 10.0.0.1.
        return filter_var($value, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME) !== false
            && !preg_match('/(^|\.)(\d+|0x[0-9a-f]*)\.?$/i', $value);
    }

    /**
     * Replace host names by an address, as the firewall itself resolves them.
     * @return array host name => all its addresses of the IP version in use
     */
    private function resolveHostNames(&$input, &$errors)
    {
        $found = [];
        foreach (['source', 'destination'] as $name) {
            if ($this->isAddress($input[$name])) {
                $addresses = [$input[$name]];
            } elseif ($this->isHostName($input[$name])) {
                $addresses = [];
                $hints = ['ai_socktype' => SOCK_STREAM];
                foreach (@socket_addrinfo_lookup($input[$name], null, $hints) ?: [] as $info) {
                    $address = socket_addrinfo_explain($info)['ai_addr'];
                    $addresses[] = $address['sin_addr'] ?? $address['sin6_addr'];
                }
                if (empty($addresses)) {
                    $errors[$name] = gettext('The firewall can\'t resolve this host name.');
                }
            } else {
                $errors[$name] = gettext('Enter an IP address or host name, or select an alias.');
                $addresses = [];
            }
            // DNS servers change the order with each answer. Sort, so that a repeated test uses the same address.
            $addresses = array_unique($addresses);
            sort($addresses, SORT_NATURAL);
            $isIPv6 = fn($address) => str_contains($address, ':');
            $found[$name] = [
                'IPv4' => array_values(array_filter($addresses, fn($address) => !$isIPv6($address))),
                'IPv6' => array_values(array_filter($addresses, $isIPv6)),
            ];
        }
        if (isset($errors['source']) || isset($errors['destination'])) {
            return [];
        }
        foreach (['IPv4', 'IPv6'] as $version) {
            if ($found['source'][$version] && $found['destination'][$version]) {
                $resolved = [];
                foreach ($found as $name => $addresses) {
                    if (!$this->isAddress($input[$name])) {
                        $resolved[$input[$name]] = $addresses[$version];
                        $input[$name] = $addresses[$version][0];
                    }
                }
                return $resolved;
            }
        }
        $errors['destination'] = gettext('Source and destination must use the same IP version.');
        return [];
    }

    private function isPort($value)
    {
        return ctype_digit($value) && strlen($value) <= 5 && $value >= 1 && $value <= 65535;
    }

    /**
     * @return array device name => description of all assigned interfaces
     */
    private function interfaces()
    {
        $result = [];
        foreach (Config::getInstance()->object()->interfaces->children() as $key => $interface) {
            $device = (string)$interface->if;
            if ($device !== '') {
                $result[$device] = (string)$interface->descr ?: strtoupper($key);
            }
        }
        asort($result, SORT_NATURAL | SORT_FLAG_CASE);
        return $result;
    }

    /**
     * @return array rules that OPNsense creates itself and rules in the old format
     */
    private function rulesOutsideModel()
    {
        $rules = json_decode((new Backend())->configdRun('filter list non_mvc_rules') ?? '', true);
        return is_array($rules) ? $rules : [];
    }

    /**
     * @return array label in pf => filter rule as configured, loaded or not, in the order of evaluation
     */
    private function rules()
    {
        $interfaces = [];
        foreach (Config::getInstance()->object()->interfaces->children() as $key => $interface) {
            $interfaces[$key] = (string)$interface->descr ?: strtoupper($key);
        }
        $rules = [];
        foreach ((new Filter())->rules->rule->iterateItems() as $uuid => $node) {
            $rules[] = ['uuid' => $uuid] + $node->getNodeContent();
        }
        array_push($rules, ...$this->rulesOutsideModel());
        usort($rules, fn($a, $b) => strnatcmp($a['sort_order'] ?? '', $b['sort_order'] ?? ''));

        $result = [];
        foreach ($rules as $rule) {
            $names = array_map(
                fn($key) => $interfaces[$key] ?? $key,
                array_filter(explode(',', $rule['interface'] ?? ''), 'strlen')
            );
            $versions = ['inet' => 'IPv4', 'inet6' => 'IPv6'];
            $protocol = strtoupper($rule['protocol'] ?? '');
            $details = [
                (!empty($rule['interfacenot']) && $names ? 'not ' : '') . implode('+', $names),
                // Automatic rules have no action if they pass.
                ($rule['action'] ?? '') ?: 'pass',
                ($rule['direction'] ?? '') === 'out' ? 'out' : '',
                $versions[$rule['ipprotocol'] ?? ''] ?? '',
                trim(($protocol === 'ANY' ? '' : $protocol) . ' ' . ($rule['destination_port'] ?? '')),
            ];
            $result[$rule['uuid']] = [
                'id' => $rule['uuid'],
                'name' => ($rule['description'] ?? '') ?: gettext('(no description)'),
                'details' => implode(', ', array_filter($details, 'strlen')),
                'enabled' => !empty($rule['enabled']),
                'automatic' => !empty($rule['is_automatic']),
            ];
        }
        return $result;
    }

    /**
     * Simulate a connection; changes nothing on the firewall.
     */
    public function runAction()
    {
        if (!$this->request->isPost()) {
            return ['error' => gettext('Use POST for this request.')];
        }
        $input = [];
        foreach (['source', 'destination', 'protocol', 'port', 'source_port', 'interface', 'rule'] as $name) {
            $value = $this->request->getPost($name, null, '');
            $input[$name] = is_scalar($value) ? trim((string)$value) : '';
        }

        $errors = $this->validate($input);
        $resolved = $this->resolveHostNames($input, $errors);
        if (!empty($errors)) {
            return ['validations' => $errors];
        }

        $service = $input['protocol'];
        if (in_array($service, self::PROTOCOLS_WITH_PORT, true)) {
            $service .= '/' . (int)$input['port'];
        }
        $response = (new Backend())->configdpRun('ruletester run', [
            $input['interface'],
            $input['source_port'] === '' ? '50000' : (string)(int)$input['source_port'],
            $input['source'],
            $input['destination'],
            $service,
            $input['rule'],
        ]);
        $result = json_decode($response ?? '', true);
        if (!is_array($result)) {
            return ['error' => gettext('The rule tester failed, see System: Log Files: Backend.')];
        }
        if (empty($result['rule_loaded']) && !empty($result['results'])) {
            $result['rule_problem'] = $this->rules()[$input['rule']]['enabled']
                ? gettext('The rule to test is not loaded on the firewall. Apply the changes of the firewall rules and test again.')
                : gettext('The rule to test is disabled, so it has no effect.');
        }
        $result['resolved'] = [];
        foreach ($resolved as $host => $addresses) {
            $result['resolved'][] = ['host' => $host, 'addresses' => $addresses];
        }
        return $this->addRulePages($result);
    }

    /**
     * Add the address of the settings page to each rule, null if it has none.
     */
    private function addRulePages($result)
    {
        // Updates of OPNsense 26.7 replaced the first address by the second one.
        $lookup = file_exists('/usr/local/www/firewall_rule_lookup.php')
            ? '/firewall_rule_lookup.php?rid='
            : '/ui/diagnostics/firewall/rule_lookup?rid=';
        $pages = [];
        foreach ($this->rulesOutsideModel() as $rule) {
            if (!empty($rule['ref'])) {
                $pages[$rule['uuid']] = true;
            }
        }
        $addPage = function ($rule) use ($pages, $lookup) {
            // Rules from Firewall: Rules have their UUID as label.
            $isUuid = preg_match('/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/', $rule['label']) === 1;
            $hasPage = $isUuid || isset($pages[$rule['label']]);
            return $rule + ['page' => $hasPage ? $lookup . rawurlencode($rule['label']) : null];
        };
        foreach ($result['results'] ?? [] as $n => $single) {
            foreach ($single['phases'] as $i => $phase) {
                foreach (['rule', 'tested'] as $key) {
                    if (!empty($phase[$key])) {
                        $phase[$key] = $addPage($phase[$key]);
                    }
                }
                foreach (['uncertain', 'late', 'near'] as $key) {
                    $phase[$key] = array_map($addPage, $phase[$key]);
                }
                $result['results'][$n]['phases'][$i] = $phase;
            }
        }
        return $result;
    }

    private function validate($input)
    {
        $errors = [];
        if (in_array($input['protocol'], self::PROTOCOLS_WITH_PORT, true)) {
            if (!$this->isPort($input['port'])) {
                $errors['port'] = gettext('Enter a port between 1 and 65535 or select an alias.');
            }
        } elseif (!in_array($input['protocol'], self::PROTOCOLS_WITHOUT_PORT, true)) {
            $errors['protocol'] = gettext('Select a protocol.');
        }
        if ($input['source_port'] !== '' && !$this->isPort($input['source_port'])) {
            $errors['source_port'] = gettext('Enter a port between 1 and 65535 or select an alias.');
        }
        if ($input['interface'] !== '' && !isset($this->interfaces()[$input['interface']])) {
            $errors['interface'] = gettext('Unknown interface.');
        }
        if ($input['rule'] !== '' && !isset($this->rules()[$input['rule']])) {
            $errors['rule'] = gettext('This rule does not exist any more. Reload the page.');
        }
        return $errors;
    }
}
