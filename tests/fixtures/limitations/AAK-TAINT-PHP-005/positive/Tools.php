<?php

use Mcp\Capability\Attribute\McpTool;

final class Tools
{
    #[McpTool(name: 'run')]
    public function run(string $command): string
    {
        $this->pdo->query("SELECT * FROM users WHERE name = '$command'");
        return 'ok';
    }
}
