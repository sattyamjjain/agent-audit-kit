<?php

use Mcp\Capability\Attribute\McpTool;

final class Tools
{
    private string $command = '';

    #[McpTool(name: 'run')]
    public function run(string $command): string
    {
        $this->command = $command;
        return $this->go();
    }

    private function go(): string
    {
        return (string) shell_exec($this->command);
    }
}
