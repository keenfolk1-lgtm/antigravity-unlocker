import { RELEASE_CONFIG, type SiteContent } from '../data/content';

export interface FooterProps {
  content: SiteContent;
}

export function Footer({ content }: FooterProps) {
  const { footer, a11y } = content;
  const links = [
    { label: footer.links.github, href: RELEASE_CONFIG.links.repo },
    { label: footer.links.releases, href: RELEASE_CONFIG.links.releases },
    { label: footer.links.telegram, href: RELEASE_CONFIG.links.telegram },
    { label: footer.links.pixelstore, href: RELEASE_CONFIG.links.pixelstore },
    { label: footer.links.donate, href: RELEASE_CONFIG.links.donate },
  ];

  return (
    <footer className="site-footer">
      <div className="container footer-inner">
        <div className="footer-brand">
          <img src="./avatar.png" alt={a11y.brandLogoAlt} width={20} height={20} />
          <span>{footer.tagline}</span>
        </div>
        <div className="footer-links">
          {links.map((link) => (
            <a
              key={link.href}
              href={link.href}
              target="_blank"
              rel="noopener noreferrer"
            >
              {link.label}
            </a>
          ))}
        </div>
      </div>
    </footer>
  );
}
