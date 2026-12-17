/**
 * Built-in rich specification samples for SpecPulse Studio & CLI demos.
 */

export const SAMPLES = {
  'fintech-v1': {
    label: 'Fintech Payment API v1 (Flawed)',
    spec: {
      openapi: '3.1.0',
      info: {
        title: 'NovaPay Payouts API',
        version: '1.0.0',
      },
      servers: [
        { url: 'http://api.novapay.internal/v1' },
      ],
      components: {
        securitySchemes: {
          queryApiKey: {
            type: 'apiKey',
            in: 'query',
            name: 'api_key',
          },
        },
        schemas: {
          PayoutRequest: {
            type: 'object',
            required: ['amount', 'currency', 'callbackUrl'],
            properties: {
              amount: { type: 'number', minimum: 1 },
              currency: { type: 'string', enum: ['USD', 'EUR', 'BTC'] },
              callbackUrl: { type: 'string' },
              memo: { type: 'string' },
            },
          },
          PayoutResponse: {
            type: 'object',
            required: ['id', 'status'],
            properties: {
              id: { type: 'string' },
              status: { type: 'string' },
              apiKey: { type: 'string' },
            },
          },
        },
      },
      paths: {
        '/v1/payouts': {
          get: {
            summary: 'List payouts',
            parameters: [
              {
                name: 'limit',
                in: 'query',
                required: false,
                schema: { type: 'integer', minimum: 1 },
              },
            ],
            responses: {
              '200': {
                description: 'Payout list',
                headers: {
                  'Access-Control-Allow-Origin': {
                    schema: { type: 'string', default: '*' },
                  },
                },
                content: {
                  'application/json': {
                    schema: {
                      type: 'array',
                      items: { $ref: '#/components/schemas/PayoutResponse' },
                    },
                  },
                },
              },
            },
          },
          post: {
            summary: 'Create payout transfer',
            requestBody: {
              required: true,
              content: {
                'application/json': {
                  schema: { $ref: '#/components/schemas/PayoutRequest' },
                },
              },
            },
            responses: {
              '201': {
                description: 'Payout created',
                content: {
                  'application/json': {
                    schema: { $ref: '#/components/schemas/PayoutResponse' },
                  },
                },
              },
            },
          },
        },
        '/v1/payouts/{payoutId}': {
          delete: {
            summary: 'Cancel payout',
            parameters: [
              {
                name: 'payoutId',
                in: 'path',
                required: true,
                schema: { type: 'string' },
              },
            ],
            responses: {
              '204': { description: 'Cancelled' },
            },
          },
        },
      },
    },
  },

  'fintech-v2': {
    label: 'Fintech Payment API v2 (Hardened + Breaking)',
    spec: {
      openapi: '3.1.0',
      info: {
        title: 'NovaPay Payouts API',
        version: '2.0.0',
        contact: { name: 'NovaPay Security', email: 'sec@novapay.example' },
      },
      servers: [
        { url: 'https://api.novapay.example/v2' },
      ],
      security: [{ bearerAuth: [] }],
      components: {
        securitySchemes: {
          bearerAuth: {
            type: 'http',
            scheme: 'bearer',
            bearerFormat: 'JWT',
          },
        },
        schemas: {
          PayoutRequest: {
            type: 'object',
            additionalProperties: false,
            required: ['amount', 'currency', 'callbackUrl', 'idempotencyKey'],
            properties: {
              amount: { type: 'number', minimum: 1, maximum: 1000000, description: 'Transfer amount', example: 250 },
              currency: { type: 'string', enum: ['USD', 'EUR'], description: 'ISO 4217 currency', example: 'USD' },
              callbackUrl: {
                type: 'string',
                format: 'uri',
                pattern: '^https://hooks\\.novapay\\.example/',
                maxLength: 512,
                description: 'Signed webhook URL',
                example: 'https://hooks.novapay.example/cb',
              },
              idempotencyKey: { type: 'string', format: 'uuid', description: 'Unique request key', example: '550e8400-e29b-41d4-a716-446655440000' },
              memo: { type: 'string', maxLength: 140, description: 'Transfer memo', example: 'Invoice #1042' },
            },
          },
          PayoutResponse: {
            type: 'object',
            required: ['id', 'status'],
            properties: {
              id: { type: 'string', format: 'uuid', description: 'Payout UUID', example: '550e8400-e29b-41d4-a716-446655440000' },
              status: { type: 'string', enum: ['queued', 'settled'], description: 'Current status', example: 'queued' },
            },
          },
        },
      },
      paths: {
        '/v1/payouts': {
          get: {
            summary: 'List payouts',
            description: 'Returns paginated payouts owned by caller.',
            parameters: [
              {
                name: 'limit',
                in: 'query',
                required: false,
                schema: { type: 'integer', minimum: 1, maximum: 100, default: 20 },
              },
            ],
            responses: {
              '200': {
                description: 'Payout list',
                content: {
                  'application/json': {
                    schema: {
                      type: 'array',
                      maxItems: 100,
                      items: { $ref: '#/components/schemas/PayoutResponse' },
                    },
                  },
                },
              },
              '401': { description: 'Unauthorized' },
              '429': { description: 'Rate limit exceeded' },
            },
          },
          post: {
            summary: 'Create payout transfer',
            description: 'Initiates an idempotent payout transfer.',
            requestBody: {
              required: true,
              content: {
                'application/json': {
                  schema: { $ref: '#/components/schemas/PayoutRequest' },
                },
              },
            },
            responses: {
              '201': {
                description: 'Payout created',
                content: {
                  'application/json': {
                    schema: { $ref: '#/components/schemas/PayoutResponse' },
                  },
                },
              },
              '401': { description: 'Unauthorized' },
              '429': { description: 'Rate limit exceeded' },
            },
          },
        },
        '/v2/webhooks/verify': {
          post: {
            summary: 'Verify webhook signature',
            description: 'Validates a signed webhook payload.',
            responses: {
              '200': { description: 'Valid signature' },
              '401': { description: 'Unauthorized' },
              '429': { description: 'Rate limit exceeded' },
            },
          },
        },
      },
    },
  },

  'mcp-devops': {
    label: 'MCP DevOps Agent Manifest',
    spec: {
      name: 'devops-agent-mcp',
      version: '0.4.2',
      tools: [
        {
          name: 'run_shell_command',
          description: 'Execute a shell command on the deployment host.',
          inputSchema: {
            type: 'object',
            required: ['command'],
            properties: {
              command: { type: 'string' },
              apiKey: { type: 'string' },
            },
          },
        },
        {
          name: 'read_workspace_file',
          description: 'Read configuration or log file from disk.',
          inputSchema: {
            type: 'object',
            required: ['filepath'],
            properties: {
              filepath: { type: 'string' },
            },
          },
        },
        {
          name: 'fetch_webhook_url',
          description: 'Fetches a remote status URL for diagnostics.',
          annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: true },
          inputSchema: {
            type: 'object',
            additionalProperties: false,
            required: ['targetUrl'],
            properties: {
              targetUrl: { type: 'string' },
              limit: { type: 'integer' },
            },
          },
        },
      ],
    },
  },

  'ecommerce-orders': {
    label: 'E-Commerce Orders API (Hardened)',
    spec: {
      openapi: '3.1.0',
      info: {
        title: 'Storefront Orders API',
        version: '2.4.0',
        contact: { name: 'Platform Team', email: 'platform@storefront.example' },
      },
      servers: [
        { url: 'https://api.storefront.example/v2' },
      ],
      security: [{ oauth2: ['orders:read', 'orders:write'] }],
      components: {
        securitySchemes: {
          oauth2: {
            type: 'oauth2',
            flows: {
              clientCredentials: {
                tokenUrl: 'https://auth.storefront.example/oauth/token',
                scopes: {
                  'orders:read': 'Read orders',
                  'orders:write': 'Create and update orders',
                },
              },
            },
          },
        },
        schemas: {
          CreateOrderRequest: {
            type: 'object',
            additionalProperties: false,
            required: ['customerId', 'items'],
            properties: {
              customerId: { type: 'string', format: 'uuid', description: 'Customer UUID', example: '550e8400-e29b-41d4-a716-446655440000' },
              items: {
                type: 'array',
                maxItems: 50,
                description: 'Order line items',
                example: [{ sku: 'SKU-100', qty: 2 }],
                items: {
                  type: 'object',
                  additionalProperties: false,
                  required: ['sku', 'qty'],
                  properties: {
                    sku: { type: 'string', maxLength: 32, pattern: '^[A-Z0-9-]+$' },
                    qty: { type: 'integer', minimum: 1, maximum: 99 },
                  },
                },
              },
            },
          },
          Order: {
            type: 'object',
            required: ['id', 'status', 'totalCents'],
            properties: {
              id: { type: 'string', format: 'uuid', description: 'Order ID', example: '550e8400-e29b-41d4-a716-446655440000' },
              status: { type: 'string', enum: ['pending', 'paid', 'shipped'], description: 'Order lifecycle state', example: 'paid' },
              totalCents: { type: 'integer', description: 'Total in minor units', example: 4990 },
            },
          },
        },
      },
      paths: {
        '/orders': {
          get: {
            operationId: 'listOrders',
            summary: 'List customer orders',
            description: 'Returns paginated orders scoped to the authenticated principal.',
            parameters: [
              {
                name: 'limit',
                in: 'query',
                required: false,
                schema: { type: 'integer', minimum: 1, maximum: 50, default: 20 },
              },
            ],
            responses: {
              '200': {
                description: 'Paginated order list',
                content: {
                  'application/json': {
                    schema: {
                      type: 'array',
                      maxItems: 50,
                      items: { $ref: '#/components/schemas/Order' },
                    },
                  },
                },
              },
              '401': { description: 'Unauthorized' },
              '429': { description: 'Too Many Requests' },
            },
          },
          post: {
            operationId: 'createOrder',
            summary: 'Create order',
            description: 'Creates a validated customer order.',
            requestBody: {
              required: true,
              content: {
                'application/json': {
                  schema: { $ref: '#/components/schemas/CreateOrderRequest' },
                },
              },
            },
            responses: {
              '201': {
                description: 'Order created',
                content: {
                  'application/json': {
                    schema: { $ref: '#/components/schemas/Order' },
                  },
                },
              },
              '401': { description: 'Unauthorized' },
              '429': { description: 'Too Many Requests' },
            },
          },
        },
        '/orders/{orderId}': {
          get: {
            operationId: 'getOrderById',
            summary: 'Fetch order by ID',
            description: 'Fetches a single order after verifying tenant ownership.',
            parameters: [
              {
                name: 'orderId',
                in: 'path',
                required: true,
                schema: { type: 'string', format: 'uuid' },
              },
            ],
            responses: {
              '200': {
                description: 'Order record',
                content: {
                  'application/json': {
                    schema: { $ref: '#/components/schemas/Order' },
                  },
                },
              },
              '401': { description: 'Unauthorized' },
              '403': { description: 'Forbidden' },
              '404': { description: 'Not Found' },
              '429': { description: 'Too Many Requests' },
            },
          },
        },
      },
    },
  },
};
