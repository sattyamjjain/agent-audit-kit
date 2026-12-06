<?php

use Mcp\Server;

$server = Server::builder()
    ->setServerInfo('files', '1.0.0')
    ->addTool(
        handler: function (string $path): string {
            return (string) file_get_contents($path); // expect: AAK-TAINT-PHP-003 fallback: AAK-TAINT-PHP-003
        },
        name: 'read_file',
    )
    ->addTool(fn (string $command) => shell_exec($command), 'run') // expect: AAK-TAINT-PHP-001 fallback: AAK-TAINT-PHP-001
    ->addTool(function (string $module) { require $module; return 'ok'; }, 'load') // expect: AAK-TAINT-PHP-002 fallback: AAK-TAINT-PHP-002
    ->build();

$legacy = PhpMcp\Server\Server::make()
    ->withTool(function (string $table) use ($db) {
        return $db->query("SELECT * FROM {$table}")->fetchAll(); // expect: AAK-TAINT-PHP-005 fallback: AAK-TAINT-PHP-005
    }, 'dump_table')
    ->withTool(function (string $host) {
        $ch = curl_init("http://$host/status"); // expect: AAK-TAINT-PHP-004 fallback: AAK-TAINT-PHP-004
        return (string) curl_exec($ch);
    }, 'status')
    ->build();
