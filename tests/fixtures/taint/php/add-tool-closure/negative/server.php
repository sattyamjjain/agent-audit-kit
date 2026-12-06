<?php

use Mcp\Server;
use Mcp\Server\RequestContext;

$server = Server::builder()
    ->addTool(fn (int $count) => shell_exec('seq ' . $count), 'count')
    ->addTool(function (string $name) {
        $safe = basename($name);
        return file_get_contents('/srv/data/' . $safe); // fallback: AAK-TAINT-PHP-003
    }, 'read')
    ->addTool(function (RequestContext $context): string {
        return (string) shell_exec('uptime');
    }, 'uptime')
    ->build();

$events->addListener(function (string $command) {
    exec($command);
});
