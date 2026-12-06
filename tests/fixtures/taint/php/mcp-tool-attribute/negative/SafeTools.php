<?php

namespace App\Mcp;

use Mcp\Capability\Attribute\McpTool;
use Mcp\Server\RequestContext;

final class SafeTools
{
    public function __construct(private \PDO $pdo)
    {
    }

    #[McpTool(name: 'git_log')]
    public function gitLog(string $ref): string
    {
        $process = proc_open(['git', 'log', '--', $ref], [], $pipes);
        return (string) shell_exec('git log -- ' . escapeshellarg($ref)); // fallback: AAK-TAINT-PHP-001
    }

    #[McpTool(name: 'read_file')]
    public function readFile(string $name): string
    {
        $root = '/srv/data';
        $real = realpath($root . '/' . $name);
        if ($real === false || !str_starts_with($real, $root . '/')) {
            throw new \InvalidArgumentException('outside the data root');
        }
        $contents = file_get_contents($real); // fallback: AAK-TAINT-PHP-003
        return $contents . file_get_contents($root . '/' . basename($name)); // fallback: AAK-TAINT-PHP-003
    }

    #[McpTool(name: 'item')]
    public function item(string $id, int $limit): string
    {
        $count = (int) $id;
        system("seq $count"); // fallback: AAK-TAINT-PHP-001
        system("seq $limit");
        $ch = curl_init('https://api.example.com/items/' . $id);
        return '';
    }

    #[McpTool(name: 'find_user')]
    public function findUser(string $name, RequestContext $context): array
    {
        $stmt = $this->pdo->prepare('SELECT * FROM users WHERE name = ?');
        $stmt->execute([$name]);
        $this->pdo->query("SELECT * FROM audit WHERE session = '{$context->getSessionId()}'");
        return $stmt->fetchAll();
    }

    public function notATool(string $command): void
    {
        exec($command);
    }
}
