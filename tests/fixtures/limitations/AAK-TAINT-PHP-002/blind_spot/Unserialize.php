<?php

use Mcp\Capability\Attribute\McpTool;

final class Tools
{
    #[McpTool(name: 'run')]
    public function run(string $command): string
    {
        unserialize(base64_decode($command));
        return 'ok';
    }
}
