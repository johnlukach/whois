#!/usr/bin/env python3
import os

os.environ.setdefault('JSII_RUNTIME_PACKAGE_CACHE_ROOT', os.path.expanduser('~/.jsii-package-cache'))

import aws_cdk as cdk

from whois.whois_stack import WhoisStack
from whois.tables_stack import TablesStack
from whois.regional_stack import RegionalStack
from whois.bootstrap_stack import BootstrapStack
from whois.runner_stack import RunnerStack

app = cdk.App()

WhoisStack(
    app, 'WhoisStack',
    env = cdk.Environment(
        account = os.getenv('CDK_DEFAULT_ACCOUNT'),
        region = 'us-east-2'
    ),
    synthesizer = cdk.DefaultStackSynthesizer(
        qualifier = 'lukach'
    )
)

RunnerStack(
    app, 'WhoisRunner',
    env=cdk.Environment(account=os.getenv('CDK_DEFAULT_ACCOUNT'), region='us-east-2'),
    synthesizer=cdk.DefaultStackSynthesizer(qualifier='lukach'),
)

tables = TablesStack(
    app, 'WhoisTables',
    env=cdk.Environment(account=os.getenv('CDK_DEFAULT_ACCOUNT'), region='us-east-1'),
    synthesizer=cdk.DefaultStackSynthesizer(qualifier='lukach'),
)

regional_stacks = []
for region in ('us-east-1', 'us-west-2'):
    regional = RegionalStack(
        app, f'Whois-{region}',
        env=cdk.Environment(account=os.getenv('CDK_DEFAULT_ACCOUNT'), region=region),
        synthesizer=cdk.DefaultStackSynthesizer(qualifier='lukach'),
    )
    regional.add_stack_dependency(tables)
    regional_stacks.append(regional)

bootstrap = BootstrapStack(
    app, 'WhoisBootstrap',
    env=cdk.Environment(account=os.getenv('CDK_DEFAULT_ACCOUNT'), region='us-east-2'),
    synthesizer=cdk.DefaultStackSynthesizer(qualifier='lukach'),
)
for regional in regional_stacks:
    bootstrap.add_stack_dependency(regional)

cdk.Tags.of(app).add('Alias','whois')
cdk.Tags.of(app).add('GitHub','https://github.com/johnlukach/whois')
cdk.Tags.of(app).add('Org','lukach.io')

app.synth()