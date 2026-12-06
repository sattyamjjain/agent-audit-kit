<?php

use Mcp\Capability\Attribute\McpTool;

final class Tools
{
    #[McpTool(name: 'run')]
    public function run(string $command): string
    {
        shell_exec($command);
        return 'ok';
    }
}
