import React from 'react';
import clsx from 'clsx';
import styles from './SimpleStep.module.scss';

const FeatureList = [
	{
		steps: [
			{
				icon: require('../../../static/img/hand.svg').default,
				title: 'Key storage options',
				description:
					'Signatory works with HSMs, Cloud KMS and TEEs. On-disk keys are for development and testing.',
			},
			{
				icon: require('../../../static/img/book.svg').default,
				title: 'Protocol‑aware policy enforcement',
				description:
					'Set explicit Tezos policies (kinds, requests, JWT, remote policy). Signatory validates requests and watermarks before delegating to your HSM/KMS/TEE.',
			},
			{
				icon: require('../../../static/img/work-briefcase.svg').default,
				title: 'For bakers, validators, and apps',
				description:
					'Use Signatory for baking/validator infrastructure and application workflows alike—such as exchanges, custodians, or oracles. A single signer enforces policy and watermarks while keys remain in your HSM/KMS/TEE.',
			},
			{
				icon: require('../../../static/img/systems.svg').default,
				title: 'Modular external policy (callback)',
				description: (
					<>
						Integrate bespoke controls without forking Signatory using the remote policy hook. Signatory POSTs operation + metadata; your service returns allow/deny (optionally signed). See <a href="https://signatory.io/docs/remote_policy">Remote Policy</a>.
					</>
				),
			},
			{
				icon: require('../../../static/img/lenz.svg').default,
				title: 'Built with observability',
				description:
					'Critical infrastructure monitoring is crucial. Signatory exposes operational metrics for Prometheus allowing teams to monitor operations with the tools they have already invested in.',
			},
		],
	},
];

function Feature({ steps }) {
	return (
		<div className={styles.content}>
			<div className={styles.maintenanceNotice}>
				<div className={styles.maintenanceHeader}>
					<span className={styles.maintenanceBadge}>End of maintenance</span>
				</div>
				<p>
					<strong>ECAD Labs no longer maintains Signatory.</strong> Operators should not expect security patches, dependency updates, bug fixes or compatibility testing for future Tezos protocol upgrades.
				</p>
				<p>
					We published <a href="https://github.com/ecadlabs/signatory/releases/tag/v1.4.1">v1.4.1</a> in October 2026 as a one-time security update. Ongoing maintenance did not resume.
				</p>
				<p>
					Existing operators should assess their exposure and plan for independent maintenance or migration. We do not recommend new production deployments without a maintenance plan.
				</p>
				<p>
					See our <a href="https://forum.tezosagora.org/t/signatory-remote-signer-end-of-ecad-labs-maintenance/7093">June 2026 announcement</a> for background and migration options. For commercial support enquiries, contact <a href="mailto:info@ecadlabs.com">info@ecadlabs.com</a>.
				</p>
			</div>
			<div className={styles.simpleStepsContainer}>
				<div className={styles.steps}>
					{steps.map((step, idx) => (
						<div
							className={
								idx % 2 === 0
									? styles.stepContainerLeft
									: styles.stepContainerRight
							}
							key={idx}
						>
							<div className={styles.stepBox}>
								<step.icon alt={step.title} />
								<div className={styles.textContainer}>
									<h4 className={styles.stepTitle}>{step.title}</h4>
									<p className={styles.stepDescription}>{step.description}</p>
								</div>
							</div>
						</div>
					))}
				</div>
			</div>
		</div>
	);
}

export default function SimpleStep() {
	return (
		<section className={styles.features}>
			<div className={styles.container}>
				<Feature {...FeatureList[0]} />
			</div>
		</section>
	);
}
