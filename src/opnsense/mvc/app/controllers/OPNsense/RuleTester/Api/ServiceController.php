<?php

namespace OPNsense\RuleTester\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;

class ServiceController extends ApiControllerBase
{
    private const PROTOCOLS_WITH_PORT = ['tcp', 'udp', 'tcp+udp'];
    private const PROTOCOLS_WITHOUT_PORT = ['icmp', 'esp', 'gre'];

    /**
     * @return array device name => description of all assigned interfaces
     */
    public function interfacesAction()
    {
        $result = [];
        foreach (Config::getInstance()->object()->interfaces->children() as $key => $interface) {
            $device = (string)$interface->if;
            if ($device !== '') {
                $result[$device] = (string)$interface->descr ?: strtoupper($key);
            }
        }
        asort($result, SORT_NATURAL | SORT_FLAG_CASE);
        return ['interfaces' => $result];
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
        foreach (['source', 'destination', 'protocol', 'port', 'source_port', 'interface'] as $name) {
            $value = $this->request->getPost($name, null, '');
            $input[$name] = is_scalar($value) ? trim((string)$value) : '';
        }

        $errors = $this->validate($input);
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
        ]);
        $result = json_decode($response ?? '', true);
        if (!is_array($result)) {
            return ['error' => gettext('The rule tester failed, see System: Log Files: Backend.')];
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
        $automatic = json_decode((new Backend())->configdRun('filter list non_mvc_rules') ?? '', true);
        foreach (is_array($automatic) ? $automatic : [] as $rule) {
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
                if (!empty($phase['rule'])) {
                    $phase['rule'] = $addPage($phase['rule']);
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
        $isPort = fn($value) => ctype_digit($value) && strlen($value) <= 5 && $value >= 1 && $value <= 65535;
        foreach (['source', 'destination'] as $name) {
            if (filter_var($input[$name], FILTER_VALIDATE_IP) === false) {
                $errors[$name] = gettext('Enter an IP address.');
            }
        }
        if (empty($errors) && str_contains($input['source'], ':') != str_contains($input['destination'], ':')) {
            $errors['destination'] = gettext('Source and destination must use the same IP version.');
        }
        if (in_array($input['protocol'], self::PROTOCOLS_WITH_PORT, true)) {
            if (!$isPort($input['port'])) {
                $errors['port'] = gettext('Enter a port between 1 and 65535.');
            }
        } elseif (!in_array($input['protocol'], self::PROTOCOLS_WITHOUT_PORT, true)) {
            $errors['protocol'] = gettext('Select a protocol.');
        }
        if ($input['source_port'] !== '' && !$isPort($input['source_port'])) {
            $errors['source_port'] = gettext('Enter a port between 1 and 65535.');
        }
        if ($input['interface'] !== '' && !isset($this->interfacesAction()['interfaces'][$input['interface']])) {
            $errors['interface'] = gettext('Unknown interface.');
        }
        return $errors;
    }
}
