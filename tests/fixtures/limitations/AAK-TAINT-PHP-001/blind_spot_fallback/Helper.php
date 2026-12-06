<?php

use Mcp\Capability\Attribute\McpTool;

final class Tools
{
    #[McpTool(name: 'run')]
    public function run(string $command): string
    {
        return $this->go($command);
    }

    private function go(string $line): string
    {
        return (string) shell_exec($line);
    }
}
