<style>
    #ruletester_form td { vertical-align: middle; }
    #ruletester_form td label { margin-bottom: 0; }
    #ruletester_form .help-block:empty { display: none; }
    #ruletester_form .suggestions { position: relative; }
    #ruletester_form .suggestions .dropdown-menu { max-height: 300px; overflow-y: auto; }
    #ruletester_form .suggestions .dropdown-menu li a small { margin-left: 8px; }
    #ruletester_form .alias:empty { display: none; }
    /* Long rule names must not make the page wider. */
    #ruletester_form .bootstrap-select .dropdown-menu { max-width: max(100%, min(700px, 100vw - 300px)); }
    #ruletester_form .bootstrap-select .dropdown-menu li a { overflow: hidden; text-overflow: ellipsis; }
    /* Same columns in every result table, so that the badges line up. */
    #ruletester_result table { table-layout: fixed; }
    #ruletester_result col.kind { width: 110px; }
    #ruletester_result col.action { width: 95px; }
    #ruletester_result .resolved { padding: 8px 8px 0; word-break: break-word; }
    #ruletester_result .resolved small { margin-left: 8px; }
    #ruletester_result .service { margin: 0; padding: 15px 8px 5px; }
    #ruletester_result .connection { float: right; font-weight: normal; }
    #ruletester_result td .label { display: inline-block; width: 75px; padding-left: 0; padding-right: 0; text-align: center; }
</style>

<script>
$(document).ready(function () {
    const fields = ['source', 'destination', 'protocol', 'port', 'source_port', 'interface', 'rule'];
    const selects = '#ruletester_protocol, #ruletester_interface, #ruletester_rule';
    const withoutPort = ['icmp', 'esp', 'gre'];
    const storageKey = 'ruletester';
    const historyKey = 'ruletester_history';
    const historySize = 15;
    // Field => suggestion list; both address fields share one.
    const historyLists = {source: 'address', destination: 'address', port: 'port', source_port: 'source_port'};
    // Field => kind of alias that can be selected
    const aliasKinds = {source: 'address', destination: 'address', port: 'port', source_port: 'port'};
    const maxSuggestions = 100;
    let aliases = {address: [], port: []};
    const colors = {PASS: 'success', BLOCK: 'danger', UNCERTAIN: 'warning', pass: 'success', block: 'danger'};

    function badge(text, color = colors[text]) {
        return $('<span class="label"/>').addClass('label-' + color).text(text.toUpperCase());
    }

    // The API escapes "<", ">" and "&" in its answers. Undo that here, because all values
    // are inserted with text(), which is what keeps free text in rule descriptions harmless.
    function unescapeAll(value) {
        if (typeof value === 'string') {
            return $('<textarea/>').html(value).val();
        }
        if (value !== null && typeof value === 'object') {
            Object.keys(value).forEach(key => value[key] = unescapeAll(value[key]));
        }
        return value;
    }

    // Only the rule that decides shows its action in color: the others have no effect.
    function outcomeBadge(rule) {
        const texts = {
            'no match': "{{ lang._('no match') }}",
            'not used': "{{ lang._('not used') }}",
            'uncertain': "{{ lang._('uncertain') }}"
        };
        return rule.outcome === 'decides' ? badge(rule.action)
            : badge(texts[rule.outcome], rule.outcome === 'uncertain' ? 'warning' : 'default');
    }

    function ruleRow(title, rule, label) {
        const name = $('<div/>').append($('<strong/>').text(rule.description), ' ');
        if (rule.page) {
            name.append($('<a/>')
                .attr('href', rule.page)
                .attr('title', "{{ lang._('Open rule') }}")
                .append('<i class="fa fa-external-link fa-fw"/>'));
        } else {
            name.append($('<small class="text-muted"/>').text("{{ lang._('(automatic rule without settings page)') }}"));
        }
        const reasons = $('<ul style="margin: 4px 0;"/>');
        rule.reasons.forEach(reason => reasons.append($('<li/>').text(reason)));
        return $('<tr/>').append(
            $('<td/>').text(title),
            $('<td/>').append(label),
            $('<td/>').append(
                name,
                rule.reasons.length ? reasons : '',
                $('<small class="text-muted" style="word-break: break-word;"/>').text('@' + rule.number + ' ' + rule.text),
                rule.variants > 1 ? $('<div class="text-muted small"/>').text(
                    "{{ lang._('The closest of %s loaded pf rules for this rule') }}".replace('%s', rule.variants)) : ''
            )
        );
    }

    const natPages = {rdr: 'd_nat', nat: 'source_nat', binat: 'one_to_one'};

    function natRow(title, rule, change) {
        const reasons = $('<ul style="margin: 4px 0;"/>');
        rule.reasons.forEach(reason => reasons.append($('<li/>').text(reason)));
        return $('<tr/>').append(
            $('<td/>').text(title),
            $('<td/>').append('<span class="label label-info">NAT</span>'),
            $('<td/>').append(
                $('<div/>').append(
                    $('<strong/>').text(rule.description), ' ',
                    $('<a/>').attr('href', '/ui/firewall/' + natPages[rule.action])
                        .attr('title', "{{ lang._('Open NAT rules') }}")
                        .append('<i class="fa fa-external-link fa-fw"/>')),
                change ? $('<div/>').text(arrow(change)) : '',
                rule.reasons.length ? reasons : '',
                $('<small class="text-muted" style="word-break: break-word;"/>').text('@' + rule.number + ' ' + rule.text)
            )
        );
    }

    const arrow = text => text.replace('->', '\u2192');

    function showResults(results, ruleProblem, resolved) {
        $('#ruletester_result').empty();
        resolved.forEach(function (entry) {
            const [address, ...others] = entry.addresses;
            $('#ruletester_result').append($('<div class="resolved"/>').append(
                $('<span/>').text(entry.host + ' \u2192 ' + address),
                others.length ? $('<small class="text-muted"/>').text(
                    "{{ lang._('not tested: %s') }}".replace('%s', others.join(', '))) : ''));
        });
        // The same for all results, as they concern the loaded rules
        const warnings = (ruleProblem ? [ruleProblem] : []).concat(results[0].warnings);
        if (warnings.length) {
            $('#ruletester_result').append($('<div class="alert alert-warning" style="margin: 15px;"/>')
                .append(warnings.map(text => $('<div style="word-break: break-word;"/>').text(text))));
        }
        results.forEach(function (data) {
            if (results.length > 1) {
                // "a -> b, TCP 53": only the service differs between the results
                $('#ruletester_result').append($('<h3 class="service"/>').append(
                    badge(data.result), ' ', $('<span/>').text(data.packet.split(', ').pop())));
            }
            showResult(data);
        });
        $('#ruletester_box').show();
    }

    function showResult(data) {
        const result = $('#ruletester_result');
        data.phases.forEach(function (phase) {
            const body = $('<tbody/>');
            if (phase.nat.rule) {
                body.append(natRow("{{ lang._('Translates') }}", phase.nat.rule, phase.nat.change));
            }
            phase.nat.uncertain.forEach(rule => body.append(natRow("{{ lang._('Uncertain') }}", rule)));
            phase.nat.near.forEach(rule => body.append(natRow("{{ lang._('Near miss') }}", rule)));
            if (phase.nat.skips_filter) {
                body.append($('<tr/>').append($('<td colspan="3"/>').text("{{ lang._('The NAT rule passes the packet, filter rules are skipped.') }}")));
            } else if (phase.rule) {
                body.append(ruleRow("{{ lang._('Decides') }}", phase.rule, badge(phase.rule.action)));
            } else {
                body.append($('<tr/>').append($('<td colspan="3"/>').text("{{ lang._('No rule matches: pf passes the packet.') }}")));
            }
            if (phase.tested) {
                body.append(ruleRow("{{ lang._('Rule to test') }}", phase.tested, outcomeBadge(phase.tested)));
            }
            phase.uncertain.forEach(rule => body.append(ruleRow("{{ lang._('Uncertain') }}", rule, badge(rule.action, 'warning'))));
            phase.late.forEach(rule => body.append(ruleRow("{{ lang._('Too late') }}", rule, badge(rule.action, 'default'))));
            phase.near.forEach(rule => body.append(ruleRow("{{ lang._('Near miss') }}", rule, badge(rule.action, 'default'))));
            if (phase.hidden) {
                body.append($('<tr/>').append($('<td colspan="3" class="text-muted"/>')
                    .text(phase.hidden + " {{ lang._('more not shown') }}")));
            }
            const title = (phase.direction === 'in' ? "{{ lang._('Incoming on') }}" : "{{ lang._('Outgoing on') }}") + ' ' + phase.interface;
            result.append($('<table class="table table-condensed"/>').append(
                '<colgroup><col class="kind"/><col class="action"/><col/></colgroup>',
                $('<thead/>').append($('<tr/>').append($('<th colspan="3"/>').append(
                    $('<span/>').text(title), $('<span class="connection text-muted"/>').text(arrow(phase.packet))))), body));
        });
        if (data.notes.length) {
            const notes = $('<ul/>');
            data.notes.forEach(note => notes.append($('<li/>').text(note)));
            result.append($('<div style="padding: 0 15px;"/>').append($('<strong/>').text("{{ lang._('Notes') }}"), notes));
        }
    }

    function showError(text) {
        $('#ruletester_result').empty().append($('<div class="alert alert-danger" style="margin: 15px;"/>').text(text));
        $('#ruletester_box').show();
    }

    ajaxGet('/api/ruletester/service/options', {}, function (data) {
        data = unescapeAll(data || {});
        $.each(data.interfaces || {}, function (device, name) {
            $('#ruletester_interface').append($('<option/>').val(device).text(name + ' (' + device + ')'));
        });
        [["{{ lang._('Rules') }}", false], ["{{ lang._('Automatic rules') }}", true]].forEach(function ([label, automatic]) {
            const rules = (data.rules || []).filter(rule => rule.automatic === automatic);
            if (rules.length) {
                $('#ruletester_rule').append($('<optgroup/>').attr('label', label).append(rules.map(rule =>
                    $('<option/>').val(rule.id).text(rule.name + ' (' + rule.details
                        + (rule.enabled ? '' : ", {{ lang._('disabled') }}") + ')'))));
            }
        });
        aliases = data.aliases || aliases;
        restoreFields();
    });

    function loadHistory() {
        try {
            return JSON.parse(localStorage.getItem(historyKey)) || {};
        } catch (error) {
            return {};
        }
    }

    // Remember the values of a successful test, the latest first.
    function addToHistory(input) {
        const history = loadHistory();
        $.each(historyLists, function (name, list) {
            const value = input[name].trim();
            if (value) {
                history[list] = [value, ...(history[list] || []).filter(old => old !== value)].slice(0, historySize);
            }
        });
        localStorage.setItem(historyKey, JSON.stringify(history));
    }

    // The alias that stands for an address, host name or port, preferably one with this single entry
    function findAlias(name, value) {
        return aliases[aliasKinds[name]].find(alias => alias.value === value);
    }

    // Accept the typed name of an alias too, if it has a single entry.
    function replaceAliasName(name) {
        const field = $('#ruletester_' + name);
        const text = field.val().trim().toLowerCase();
        const alias = aliases[aliasKinds[name]].find(alias => alias.single && alias.name.toLowerCase() === text);
        if (alias) {
            field.val(alias.value).trigger('change');
        }
    }

    // Suggestions as a Bootstrap menu: the native <datalist> does not follow the theme.
    $.each(historyLists, function (name, list) {
        const field = $('#ruletester_' + name);
        const menu = $('<ul class="dropdown-menu"/>');
        field.wrap('<div class="suggestions"/>').after(menu, $('<small class="alias text-muted"/>'));

        function section(title, entries) {
            return entries.length ? [$('<li class="dropdown-header"/>').text(title)].concat(entries.map(entry =>
                $('<li/>').data('value', entry.value).append($('<a href="#" tabindex="-1"/>').append(
                    $('<span/>').text(entry.name || entry.value),
                    entry.name ? $('<small class="text-muted"/>').text(
                        [entry.value, entry.description].filter(Boolean).join(', ')) : '')))) : [];
        }

        function open(filter) {
            const search = filter.toLowerCase();
            const matches = entry => entry.value !== filter && [entry.value, entry.name, entry.description]
                .some(text => (text || '').toLowerCase().includes(search));
            const recent = (loadHistory()[list] || []).map(value => findAlias(name, value) || {value: value}).filter(matches);
            const found = aliases[aliasKinds[name]].filter(matches);
            const items = section("{{ lang._('Recent') }}", recent)
                .concat(section("{{ lang._('Aliases') }}", found.slice(0, maxSuggestions)));
            if (found.length > maxSuggestions) {
                items.push($('<li class="dropdown-header"/>').text("{{ lang._('Type to find more aliases') }}"));
            }
            menu.empty().append(items);
            menu.css('min-width', field.outerWidth()).toggle(items.length > 0).scrollTop(0);
        }

        function choose(item) {
            field.val(item.data('value')).trigger('change');
            menu.hide();
        }

        field.on('focus click', () => open(''));
        field.on('input', () => open(field.val().trim()));
        field.on('blur', function () {
            menu.hide();
            replaceAliasName(name);
        });
        field.on('keydown', function (event) {
            const items = menu.is(':visible') ? menu.children(':not(.dropdown-header)') : $();
            const active = items.filter('.active');
            if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
                event.preventDefault();
                if (!items.length) {
                    open('');
                    return;
                }
                const step = event.key === 'ArrowDown' ? 1 : -1;
                const next = active.length ? items.index(active) + step : (step > 0 ? 0 : items.length - 1);
                items.removeClass('active').eq(next % items.length).addClass('active')[0].scrollIntoView({block: 'nearest'});
            } else if (event.key === 'Enter' && active.length) {
                event.preventDefault();
                choose(active);
            } else if (event.key === 'Escape' || event.key === 'Enter') {
                menu.hide();
            }
        });
        // mousedown comes before the blur that closes the menu
        menu.on('mousedown', 'li', function (event) {
            event.preventDefault();
            if (!$(this).is('.dropdown-header')) {
                choose($(this));
            }
        }).on('click', 'a', event => event.preventDefault());
    });

    // Keep the input until the tab is closed, to repeat a test after changing a rule.
    function restoreFields() {
        let saved = {};
        try {
            saved = JSON.parse(sessionStorage.getItem(storageKey)) || {};
        } catch (error) {
            // unreadable entry: start with an empty form
        }
        fields.filter(name => name in saved).forEach(function (name) {
            const field = $('#ruletester_' + name);
            // An interface can be gone by now; keep the default then.
            if (!field.is('select') || field.find('option').get().some(option => option.value === saved[name])) {
                field.val(saved[name]);
            }
        });
        $(selects).selectpicker('refresh');
        updateForm();
    }

    function updateForm() {
        $('.ruletester_ports').toggle(!withoutPort.includes($('#ruletester_protocol').val()));
        Object.keys(aliasKinds).forEach(function (name) {
            const field = $('#ruletester_' + name);
            const alias = findAlias(name, field.val().trim());
            field.siblings('.alias').text(alias ? "{{ lang._('Alias: %s') }}".replace('%s', () => alias.name) : '');
        });
    }

    $('#ruletester_form').on('input change', function () {
        const values = {};
        fields.forEach(name => values[name] = $('#ruletester_' + name).val());
        sessionStorage.setItem(storageKey, JSON.stringify(values));
        updateForm();
    });

    function clearErrors() {
        $('#ruletester_form .help-block').text('').closest('tr').removeClass('has-error');
    }

    $('#ruletester_clear').click(function () {
        $('#ruletester_form')[0].reset();
        $(selects).selectpicker('refresh');
        sessionStorage.removeItem(storageKey);
        updateForm();
        clearErrors();
        $('#ruletester_box').hide();
        $('#ruletester_source').focus();
    });

    $('#ruletester_form').submit(function (event) {
        event.preventDefault();
        Object.keys(aliasKinds).forEach(replaceAliasName);
        const data = {};
        fields.forEach(name => data[name] = $('#ruletester_' + name).val());
        if (withoutPort.includes(data.protocol)) {
            data.port = data.source_port = '';
        }
        clearErrors();
        $('#ruletester_box').hide();
        $('#ruletester_run, #ruletester_clear').prop('disabled', true);
        $('#ruletester_progress').addClass('fa fa-spinner fa-pulse');
        ajaxCall('/api/ruletester/service/run', data, function (response, status) {
            response = unescapeAll(response);
            $('#ruletester_run, #ruletester_clear').prop('disabled', false);
            $('#ruletester_progress').removeClass('fa fa-spinner fa-pulse');
            if (status === 'success' && response.results) {
                addToHistory(data);
                showResults(response.results, response.rule_problem, response.resolved || []);
            } else if (response && response.validations) {
                $.each(response.validations, function (name, text) {
                    $('#ruletester_' + name + '_error').text(text).closest('tr').addClass('has-error');
                });
            } else {
                showError((response && response.error) || "{{ lang._('The request failed.') }}");
            }
        });
    });
});
</script>

<p class="__mb">
    {{ lang._('Shows which loaded rule passes or blocks a new connection, and which rules only just fail to match. No packet is sent, except to resolve host names. Existing states are not considered.') }}
</p>

<div class="content-box __mb">
    <form id="ruletester_form" autocomplete="off">
        <table class="table table-striped table-condensed">
            <colgroup><col style="width: 25%;"/><col/></colgroup>
            <tbody>
                <tr>
                    <td><label for="ruletester_source">{{ lang._('Source address') }}</label></td>
                    <td><input type="text" class="form-control" id="ruletester_source"/><span class="help-block" id="ruletester_source_error"></span></td>
                </tr>
                <tr>
                    <td><label for="ruletester_destination">{{ lang._('Destination address') }}</label></td>
                    <td><input type="text" class="form-control" id="ruletester_destination"/><span class="help-block" id="ruletester_destination_error"></span></td>
                </tr>
                <tr>
                    <td><label for="ruletester_protocol">{{ lang._('Protocol') }}</label></td>
                    <td>
                        <select class="selectpicker" id="ruletester_protocol">
                            <option value="tcp">TCP</option>
                            <option value="udp">UDP</option>
                            <option value="tcp+udp">TCP + UDP</option>
                            <option value="icmp">ICMP (ping)</option>
                            <option value="esp">ESP (IPsec)</option>
                            <option value="gre">GRE</option>
                        </select>
                        <span class="help-block" id="ruletester_protocol_error"></span>
                    </td>
                </tr>
                <tr class="ruletester_ports">
                    <td><label for="ruletester_port">{{ lang._('Destination port') }}</label></td>
                    <td><input type="text" class="form-control" id="ruletester_port"/><span class="help-block" id="ruletester_port_error"></span></td>
                </tr>
                <tr class="ruletester_ports">
                    <td><label for="ruletester_source_port">{{ lang._('Source port') }}</label></td>
                    <td><input type="text" class="form-control" id="ruletester_source_port" placeholder="{{ lang._('random') }}"/><span class="help-block" id="ruletester_source_port_error"></span></td>
                </tr>
                <tr>
                    <td><label for="ruletester_interface">{{ lang._('Incoming interface') }}</label></td>
                    <td>
                        <select class="selectpicker" id="ruletester_interface">
                            <option value="">{{ lang._('Automatic (by route)') }}</option>
                        </select>
                        <span class="help-block" id="ruletester_interface_error"></span>
                    </td>
                </tr>
                <tr>
                    <td><label for="ruletester_rule">{{ lang._('Rule to test') }}</label></td>
                    <td>
                        <select class="selectpicker" id="ruletester_rule" data-live-search="true" data-size="10">
                            <option value="">{{ lang._('None (optional)') }}</option>
                        </select>
                        <span class="help-block" id="ruletester_rule_error"></span>
                    </td>
                </tr>
                <tr>
                    <td></td>
                    <td><button type="submit" class="btn btn-primary" id="ruletester_run">{{ lang._('Test') }} <i id="ruletester_progress"></i></button>
                        <button type="button" class="btn btn-default" id="ruletester_clear">{{ lang._('Clear') }}</button></td>
                </tr>
            </tbody>
        </table>
    </form>
</div>

<div class="content-box" id="ruletester_box" style="display: none;">
    <div id="ruletester_result" class="table-responsive"></div>
</div>
