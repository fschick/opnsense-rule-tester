<?php

namespace OPNsense\RuleTester;

class IndexController extends \OPNsense\Base\IndexController
{
    public function indexAction()
    {
        $this->view->pick('OPNsense/RuleTester/index');
    }
}
