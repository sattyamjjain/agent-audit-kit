<?php

namespace App\Mcp;

use Mcp\Capability\Attribute\McpTool;
use Mcp\Server\RequestContext;

final class AdminTools
{
    public function __construct(private \PDO $pdo)
    {
    }

    #[McpTool(name: 'run_command')]
    public function runCommand(string $command, RequestContext $context): string
    {
        return (string) shell_exec('git ' . $command); // expect: AAK-TAINT-PHP-001 fallback: AAK-TAINT-PHP-001
    }

    #[McpTool(name: 'archive')]
    public function archive(string $directory): string
    {
        $process = proc_open(['sh', '-c', "tar czf /tmp/out.tgz $directory"], [], $pipes); // expect: AAK-TAINT-PHP-001 fallback: AAK-TAINT-PHP-001
        return 'started';
    }

    #[McpTool(name: 'render')]
    public function render(string $template): string
    {
        return eval('return "' . $template . '";'); // expect: AAK-TAINT-PHP-002 fallback: AAK-TAINT-PHP-002
    }

    #[McpTool(name: 'read_file')]
    public function readFile(string $name): string
    {
        $contents = file_get_contents('/srv/data/' . $name); // expect: AAK-TAINT-PHP-003 fallback: AAK-TAINT-PHP-003
        $this->remove($name);
        return (string) $contents;
    }

    private function remove(string $path): void
    {
        unlink('/srv/trash/' . $path); // expect: AAK-TAINT-PHP-003
    }

    #[McpTool(name: 'fetch')]
    public function fetch(string $url): string
    {
        $ch = curl_init();
        curl_setopt($ch, CURLOPT_URL, $url); // expect: AAK-TAINT-PHP-004 fallback: AAK-TAINT-PHP-004
        return (string) curl_exec($ch);
    }

    #[McpTool(name: 'find_user')]
    public function findUser(string $name): array
    {
        $sql = "SELECT * FROM users WHERE name = '$name'";
        return $this->pdo->query($sql)->fetchAll(); // expect: AAK-TAINT-PHP-005 fallback: AAK-TAINT-PHP-005
    }
}

#[McpTool(name: 'ping_host')]
final class PingHost
{
    public function __invoke(string $host): string
    {
        return (string) shell_exec("ping -c 1 $host"); // expect: AAK-TAINT-PHP-001 fallback: AAK-TAINT-PHP-001
    }
}
