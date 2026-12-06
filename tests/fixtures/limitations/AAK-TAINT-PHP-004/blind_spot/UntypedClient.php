<?php

use Mcp\Capability\Attribute\McpTool;

final class Tools
{
    #[McpTool(name: 'run')]
    public function run(string $command): string
    {
        $client = $this->container->get('http');
        $client->get($command);
        return 'ok';
    }
}
