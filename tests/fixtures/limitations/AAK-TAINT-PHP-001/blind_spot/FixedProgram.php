<?php

use Mcp\Capability\Attribute\McpTool;

final class Tools
{
    #[McpTool(name: 'run')]
    public function run(string $command): string
    {
        proc_open(['git', 'log', $command], [], $pipes);
        return 'ok';
    }
}
