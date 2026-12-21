package ui

import (
	"fmt"
	"strings"

	"pixeltunnel-v4/internal/config"
	"pixeltunnel-v4/internal/core"
	"pixeltunnel-v4/internal/diag"
	"pixeltunnel-v4/internal/engine"
)

func (c *Controller) renderSubHeader(
	canvas *Canvas,
	th Theme,
	s float64,
	hoverID string,
	title string,
	addText func(string, rectF, Color, fontRole, textAlign, bool),
	addHit func(string, rectF, func()),
) {
	px := func(v float64) float64 { return v * s }
	const pad = 18.0

	backRect := rectF{pad, 12, 82, 28}
	backFill, backBrd := th.Surface, th.Border
	if hoverID == "back" {
		backFill, backBrd = th.SurfaceHover, th.BorderStrong
	}
	canvas.DrawCard(px(backRect.X), px(backRect.Y), px(backRect.W), px(backRect.H), px(8), px(1), backFill, backBrd)
	DrawIcon(canvas, "back", px(backRect.X+10), px(backRect.Y+7), px(14), th.Ink)
	addText("Назад", rectF{backRect.X + 28, backRect.Y + 4, backRect.W - 32, 20}, th.Ink, fontBodyBold, alignLeft, true)
	addHit("back", backRect, func() { c.SetPanel("home") })

	addText(title, rectF{pad + 94, 14, 320, 24}, th.Ink, fontTitle, alignLeft, true)

	canvas.DrawLineAA(px(pad), px(52), px(float64(BaseWindowWidth)-pad), px(52), px(1), th.Border)
	c.renderWindowControls(canvas, th, s, hoverID, nil, false, false, addText, addHit)
}

func (c *Controller) renderDiagPanel(
	canvas *Canvas,
	th Theme,
	s float64,
	hoverID string,
	st engine.StatusDTO,
	symptom string,
	rep *diag.CausalReport,
	diagMsg string,
	autoFixSteps []diag.FixStepResult,
	busyDiag bool,
	busyAutoFix bool,
	busyRestartIDE bool,
	busyRestartCodex bool,
	lastAutoFixFailed bool,
	addText func(string, rectF, Color, fontRole, textAlign, bool),
	addHit func(string, rectF, func()),
) {
	px := func(v float64) float64 { return v * s }
	const pad = 18.0
	const colW = 336.0
	const rightX = 366.0

	_ = symptom
	c.renderSubHeader(canvas, th, s, hoverID, "Диагностика", addText, addHit)

	// --- Row 1: 5-Node Horizontal Chain Bar (y=62..102, h=40) ---
	barR := rectF{pad, 62, 684, 40}
	canvas.DrawCard(px(barR.X), px(barR.Y), px(barR.W), px(barR.H), px(8), px(1), th.Surface, th.Border)
	nodeLabels := []string{"Сеть", "Туннель", "Маршрут", "Система", "Сервисы"}
	const nw = 131.0
	const ngap = 4.0
	for i := 0; i < 5; i++ {
		nx := barR.X + 6 + float64(i)*(nw+ngap)
		nr := rectF{nx, barR.Y + 5, nw, 30}
		lbl := nodeLabels[i]
		dotCol, stTxt := th.Faint, "Ожидание"
		if rep != nil && i < len(rep.Nodes) {
			n := rep.Nodes[i]
			if strings.TrimSpace(n.Label) != "" {
				lbl = n.Label
			}
			if summary := strings.TrimSpace(n.Summary); summary != "" {
				stTxt = diag.TakeMaxRunes(summary, 15)
				switch n.State {
				case "ok":
					dotCol = th.Ok
				case "warn":
					dotCol = th.Warn
				case "fail":
					dotCol = th.Err
				default:
					dotCol = th.Muted
				}
			} else {
				switch n.State {
				case "ok":
					dotCol = th.Ok
					if n.LatencyMs > 0 {
						stTxt = fmt.Sprintf("OK · %d мс", n.LatencyMs)
					} else {
						stTxt = "OK"
					}
				case "warn":
					dotCol, stTxt = th.Warn, "Внимание"
				case "fail":
					dotCol, stTxt = th.Err, "Сбой"
				default:
					dotCol, stTxt = th.Muted, "—"
				}
			}
		}
		canvas.FillCircle(px(nr.X+7), px(nr.Y+8), px(3.0), dotCol)
		addText(lbl, rectF{nr.X + 14, nr.Y, nr.W - 16, 15}, th.Ink, fontSmall, alignLeft, true)
		addText(stTxt, rectF{nr.X + 14, nr.Y + 15, nr.W - 16, 15}, dotCol, fontBadge, alignLeft, true)
	}

	// --- Left Column (x=18, w=336): Verdict (y=110..202, h=92) + Live AutoFix OR AdviceCards (y=210..404) ---
	sumRect := rectF{pad, 110, colW, 92}
	sumBorder := th.Border
	head := "Туннель остановлен"
	expl := "Запустите туннель или нажмите «Проверить заново»."
	if (busyDiag || st.State != "disconnected") && rep == nil {
		head = "Проверка запущена…"
		expl = "Диагностируем сеть, канал, реестр и доступ к сервисам."
	}
	extraActions := 0
	if rep != nil {
		head = rep.Headline
		expl = rep.Explanation
		if len(rep.Actions) > 2 {
			extraActions = len(rep.Actions) - 2
		}
		switch rep.Severity {
		case "ok":
			sumBorder = th.OkBorder
		case "warn":
			sumBorder = th.WarnBorder
		case "critical":
			sumBorder = th.ErrBorder
		}
	}
	canvas.DrawCard(px(sumRect.X), px(sumRect.Y), px(sumRect.W), px(sumRect.H), px(8), px(1), th.StatusCardBg, sumBorder)
	headW := sumRect.W - 24
	if extraActions > 0 {
		headW = sumRect.W - 24 - 64
		badgeR := rectF{sumRect.X + sumRect.W - 12 - 58, sumRect.Y + 9, 58, 18}
		canvas.DrawCard(px(badgeR.X), px(badgeR.Y), px(badgeR.W), px(badgeR.H), px(6), px(1), th.Well, th.Border)
		addText(fmt.Sprintf("+%d ещё", extraActions), badgeR, th.Muted, fontBadge, alignCenter, true)
	}
	addText(head, rectF{sumRect.X + 12, sumRect.Y + 8, headW, 20}, th.Ink, fontBodyBold, alignLeft, true)
	addText(expl, rectF{sumRect.X + 12, sumRect.Y + 30, sumRect.W - 24, 56}, th.Muted, fontSmall, alignLeft, false)

	if busyAutoFix {
		stepsBox := rectF{pad, 210, colW, 194}
		canvas.DrawCard(px(stepsBox.X), px(stepsBox.Y), px(stepsBox.W), px(stepsBox.H), px(8), px(1), th.Surface, th.Border)
		addText("Выполняется автопочинка…", rectF{stepsBox.X + 12, stepsBox.Y + 7, colW - 24, 16}, th.Muted, fontBadge, alignLeft, true)
		maxSteps := autoFixSteps
		if len(maxSteps) > 5 {
			maxSteps = maxSteps[len(maxSteps)-5:]
		}
		for i, step := range maxSteps {
			sy := stepsBox.Y + 28 + float64(i)*32
			if i > 0 {
				canvas.DrawLineAA(px(stepsBox.X+10), px(sy-1), px(stepsBox.X+colW-10), px(sy-1), px(1), th.Border)
			}
			mark, mCol := "•", th.Accent
			switch step.Status {
			case "ok":
				mark, mCol = "✓", th.Ok
			case "fail":
				mark, mCol = "✗", th.Err
			case "skip":
				mark, mCol = "—", th.Muted
			}
			addText(mark, rectF{stepsBox.X + 10, sy + 1, 16, 16}, mCol, fontBodyBold, alignCenter, true)
			addText(step.Title, rectF{stepsBox.X + 28, sy, colW - 40, 15}, th.Ink, fontSmall, alignLeft, true)
			addText(step.Detail, rectF{stepsBox.X + 28, sy + 15, colW - 40, 14}, th.Faint, fontSmall, alignLeft, true)
		}
		if len(maxSteps) == 0 {
			addText("Шаг 1: проверяем WinINet PAC, порт 17890 и конфликты…", rectF{stepsBox.X + 14, stepsBox.Y + 84, colW - 28, 30}, th.Faint, fontSmall, alignCenter, false)
		}
	} else {
		adviceTop := 210.0
		adviceH := 194.0
		if len(autoFixSteps) > 0 {
			stripR := rectF{pad, 210, colW, 28}
			sFill, sBrd, sMark, sCol, sText := th.Surface, th.OkBorder, "✓", th.Ok, "Автопочинка завершена"
			if lastAutoFixFailed {
				sFill, sBrd, sMark, sCol, sText = th.ErrSoft, th.ErrBorder, "✗", th.Err, "Автопочинка не решила проблему"
			} else if lastTitle := lastCompletedFixTitle(autoFixSteps); lastTitle != "" {
				sText = "Починено: " + lastTitle
			}
			canvas.DrawCard(px(stripR.X), px(stripR.Y), px(stripR.W), px(stripR.H), px(7), px(1), sFill, sBrd)
			addText(sMark, rectF{stripR.X + 10, stripR.Y + 5, 14, 18}, sCol, fontBodyBold, alignCenter, true)
			addText(sText, rectF{stripR.X + 26, stripR.Y + 6, stripR.W - 36, 16}, th.Ink, fontSmall, alignLeft, true)
			adviceTop = 244.0
			adviceH = 160.0
		}

		var cards []diag.AdviceCard
		if rep != nil && len(rep.Actions) > 0 {
			cards = rep.Actions
			if len(cards) > 2 {
				cards = cards[:2]
			}
		}
		if len(cards) > 0 {
			const cardGap = 6.0
			cardH := adviceH
			if len(cards) == 2 {
				cardH = (adviceH - cardGap) / 2.0
			}
			for i, card := range cards {
				cy := adviceTop + float64(i)*(cardH+cardGap)
				cr := rectF{pad, cy, colW, cardH}
				cBrd := th.Border
				switch card.Severity {
				case "critical":
					cBrd = th.ErrBorder
				case "warn":
					cBrd = th.WarnBorder
				}
				canvas.DrawCard(px(cr.X), px(cr.Y), px(cr.W), px(cr.H), px(8), px(1), th.Surface, cBrd)
				addText(card.Title, rectF{cr.X + 12, cr.Y + 7, cr.W - 24, 20}, th.Ink, fontBodyBold, alignLeft, true)
				textW := cr.W - 24
				if strings.TrimSpace(card.ButtonLabel) != "" && strings.TrimSpace(card.Action) != "" {
					textW = cr.W - 116
					btnR := rectF{cr.X + cr.W - 102, cr.Y + 28 + (cr.H-34-30)*0.5, 90, 30}
					bFill, bBrd, bInk := th.Well, th.BorderStrong, th.Ink
					hitID := "advice-" + card.ID
					btnLbl := card.ButtonLabel
					if card.Action == "restart_ide" || card.Action == "restart_codex" {
						isBusy := (card.Action == "restart_ide" && busyRestartIDE) || (card.Action == "restart_codex" && busyRestartCodex)
						if isBusy {
							btnLbl = "Перезапуск…"
							bFill, bBrd, bInk = th.AccentSoft, th.AccentBorder, th.Accent
						} else if card.Severity == "warn" || card.Severity == "critical" {
							bFill, bBrd, bInk = Mix(th.WarnSoft, th.Warn, 0.16), th.WarnBorder, th.Warn
							if hoverID == hitID {
								bFill = Mix(th.WarnSoft, th.Warn, 0.28)
							}
						} else if hoverID == hitID {
							bFill = th.SurfaceHover
						}
					} else if hoverID == hitID {
						bFill = th.SurfaceHover
					}
					canvas.DrawCard(px(btnR.X), px(btnR.Y), px(btnR.W), px(btnR.H), px(6), px(1), bFill, bBrd)
					addText(btnLbl, btnR, bInk, fontBadge, alignCenter, true)
					actCopy := card.Action
					addHit(hitID, btnR, func() { c.TriggerAdviceAction(actCopy) })
				}
				addText(card.Detail, rectF{cr.X + 12, cr.Y + 28, textW, cr.H - 34}, th.Muted, fontSmall, alignLeft, false)
			}
		} else {
			emptyBox := rectF{pad, adviceTop, colW, adviceH}
			canvas.DrawCard(px(emptyBox.X), px(emptyBox.Y), px(emptyBox.W), px(emptyBox.H), px(8), px(1), th.Surface, th.Border)
			midY := emptyBox.Y + adviceH*0.5
			if rep != nil && rep.RootCauseID == "OK_HEALTHY" {
				addText("Всё работает без ошибок", rectF{emptyBox.X + 16, midY - 26, colW - 32, 20}, th.Ok, fontBodyBold, alignCenter, true)
				addText("Если отдельный сайт не открывается —\nдобавьте его во вкладке «Домены».", rectF{emptyBox.X + 16, midY - 2, colW - 32, 36}, th.Muted, fontSmall, alignCenter, false)
			} else {
				addText("Советы по исправлению появятся здесь после проверки", rectF{emptyBox.X + 16, midY - 15, colW - 32, 30}, th.Faint, fontSmall, alignCenter, false)
			}
		}
	}

	// --- Right Column (x=366, w=336): 4 Service Cards (y=110..309) + Status / TUN box (y=318..404, h=86) ---
	var services []diag.ServiceCheck
	if rep != nil {
		services = rep.Services
	}
	if len(services) == 0 {
		services = []diag.ServiceCheck{
			{Name: "Antigravity IDE"},
			{Name: "Gemini API"},
			{Name: "Claude API"},
			{Name: "Telegram"},
		}
	}
	for i := 0; i < 4 && i < len(services); i++ {
		sc := services[i]
		ry := 110.0 + float64(i)*51
		r := rectF{rightX, ry, colW, 46}
		bCol := th.Border
		stTxt := "Не проверялся"
		stInk := th.Faint
		if rep != nil {
			if sc.OK {
				bCol = th.OkBorder
				stTxt = fmt.Sprintf("OK · %d мс", sc.LatencyMs)
				stInk = th.Ok
			} else if sc.GeoBlock {
				bCol = th.WarnBorder
				stTxt = "403 · Регион"
				stInk = th.Warn
			} else {
				bCol = th.ErrBorder
				stTxt = "СБОЙ"
				stInk = th.Err
			}
		}
		canvas.DrawCard(px(r.X), px(r.Y), px(r.W), px(r.H), px(8), px(1), th.Surface, bCol)
		addText(sc.Name, rectF{r.X + 12, r.Y + 6, 192, 17}, th.Ink, fontBodyBold, alignLeft, true)
		addText(stTxt, rectF{r.X + r.W - 120, r.Y + 6, 108, 17}, stInk, fontBadge, alignRight, true)
		det := sc.Detail
		if routeTag := providerExitTagForService(sc.Name, st.ProviderRoutes); routeTag != "" {
			if det == "" {
				det = "Выход: " + routeTag
			} else if !strings.Contains(det, routeTag) {
				det = routeTag + " · " + det
			}
		}
		if det == "" {
			det = "Через локальный контур v4"
		}
		addText(det, rectF{r.X + 12, r.Y + 25, r.W - 24, 15}, th.Faint, fontSmall, alignLeft, true)
	}

	infoR := rectF{rightX, 318, colW, 86}
	tunErr := strings.TrimSpace(st.TUNLastError)
	envWarn := formatEnvWarning(st)
	msg := strings.TrimSpace(diagMsg)
	msgCol := th.Ok
	if strings.HasPrefix(msg, "Ошибка") || strings.HasPrefix(msg, "Не удалось") {
		msgCol = th.Err
	}
	if (tunErr != "" || envWarn != "") && msg != "" {
		alertFill, alertBrd, alertCol, alertTxt := th.WarnSoft, th.WarnBorder, th.Warn, envWarn
		if tunErr != "" {
			alertFill, alertBrd, alertCol, alertTxt = th.ErrSoft, th.ErrBorder, th.Err, "Ошибка TUN: "+tunErr
		}
		canvas.DrawCard(px(infoR.X), px(infoR.Y), px(infoR.W), px(infoR.H), px(8), px(1), alertFill, alertBrd)
		addText(alertTxt, rectF{infoR.X + 12, infoR.Y + 6, infoR.W - 24, 34}, alertCol, fontSmall, alignLeft, false)
		canvas.DrawLineAA(px(infoR.X+10), px(infoR.Y+42), px(infoR.X+infoR.W-10), px(infoR.Y+42), px(1), th.Border)
		addText(msg, rectF{infoR.X + 12, infoR.Y + 46, infoR.W - 24, 34}, msgCol, fontSmall, alignLeft, false)
	} else if tunErr != "" {
		canvas.DrawCard(px(infoR.X), px(infoR.Y), px(infoR.W), px(infoR.H), px(8), px(1), th.ErrSoft, th.ErrBorder)
		addText("Ошибка TUN: "+tunErr, rectF{infoR.X + 12, infoR.Y + 8, infoR.W - 24, 70}, th.Err, fontSmall, alignLeft, false)
	} else if envWarn != "" {
		canvas.DrawCard(px(infoR.X), px(infoR.Y), px(infoR.W), px(infoR.H), px(8), px(1), th.WarnSoft, th.WarnBorder)
		addText(envWarn, rectF{infoR.X + 12, infoR.Y + 8, infoR.W - 24, 70}, th.Warn, fontSmall, alignLeft, false)
	} else {
		canvas.DrawCard(px(infoR.X), px(infoR.Y), px(infoR.W), px(infoR.H), px(8), px(1), th.StatusCardBg, th.Border)
		if msg != "" {
			addText(msg, rectF{infoR.X + 12, infoR.Y + 8, infoR.W - 24, 70}, msgCol, fontSmall, alignLeft, false)
		} else {
			httpA := st.HTTPAddr
			if httpA == "" {
				httpA = fmt.Sprintf("127.0.0.1:%d", config.DefaultHTTPProxyPort)
			}
			socksA := st.SOCKS5Addr
			if socksA == "" {
				socksA = fmt.Sprintf("127.0.0.1:%d", config.DefaultSOCKSPort)
			}
			addText(fmt.Sprintf("PAC %s · SOCKS5 %s\nПаспорт .txt сохраняется без секретов и ключей.", httpA, socksA), rectF{infoR.X + 12, infoR.Y + 8, infoR.W - 24, 70}, th.Faint, fontSmall, alignLeft, false)
		}
	}

	// --- Bottom Action Bar strictly above floating toast (y=412..446, h=34) ---
	const btnY = 412.0
	const btnH = 34.0
	const btnGap = 8.0
	runR := rectF{pad, btnY, 130, btnH}
	fixR := rectF{runR.X + runR.W + btnGap, btnY, 242, btnH}
	copyR := rectF{fixR.X + fixR.W + btnGap, btnY, 160, btnH}
	saveR := rectF{copyR.X + copyR.W + btnGap, btnY, 128, btnH}

	runFill, runBrd, runInk := th.Surface, th.Border, th.Ink
	runLbl := "Проверить"
	if busyDiag && !busyAutoFix {
		runLbl = "Проверка…"
		runFill, runBrd, runInk = th.AccentSoft, th.AccentBorder, th.Accent
	} else if busyAutoFix {
		runFill, runBrd, runInk = th.Well, th.Border, th.Faint
	} else if hoverID == "diag-run" {
		runFill, runBrd = th.SurfaceHover, th.BorderStrong
	}
	canvas.DrawCard(px(runR.X), px(runR.Y), px(runR.W), px(runR.H), px(8), px(1), runFill, runBrd)
	DrawIcon(canvas, "diag", px(runR.X+12), px(runR.Y+10), px(14), runInk)
	addText(runLbl, rectF{runR.X + 32, runR.Y + 7, runR.W - 40, 20}, runInk, fontBodyBold, alignLeft, true)
	addHit("diag-run", runR, func() { c.TriggerDiagnostics() })

	fixFill, fixBrd, fixInk := th.CtaIdleBg, th.CtaIdleBg, th.CtaIdleInk
	fixLbl := "Починить автоматически"
	fixIconX := fixR.X + 24
	if busyAutoFix {
		fixLbl = "Починка…"
		fixFill, fixBrd, fixInk = th.AccentSoft, th.AccentBorder, th.Accent
		fixIconX = fixR.X + 74
	} else if busyDiag {
		fixFill, fixBrd, fixInk = th.Well, th.Border, th.Faint
	} else if hoverID == "diag-fix" {
		fixFill = Mix(th.CtaIdleBg, th.Muted, 0.20)
		fixBrd = fixFill
	}
	canvas.DrawCard(px(fixR.X), px(fixR.Y), px(fixR.W), px(fixR.H), px(8), px(1), fixFill, fixBrd)
	DrawIcon(canvas, "wrench", px(fixIconX), px(fixR.Y+10), px(14), fixInk)
	addText(fixLbl, rectF{fixIconX + 20, fixR.Y + 7, fixR.W - (fixIconX - fixR.X) - 28, 20}, fixInk, fontBodyBold, alignLeft, true)
	addHit("diag-fix", fixR, func() { c.TriggerAutoFix() })

	copyFill, copyBrd, copyInk := th.Surface, th.Border, th.Ink
	if hoverID == "diag-copy" {
		copyFill, copyBrd = th.SurfaceHover, th.BorderStrong
	}
	canvas.DrawCard(px(copyR.X), px(copyR.Y), px(copyR.W), px(copyR.H), px(8), px(1), copyFill, copyBrd)
	DrawIcon(canvas, "copy", px(copyR.X+39), px(copyR.Y+10), px(14), copyInk)
	addText("Для бота", rectF{copyR.X + 59, copyR.Y + 7, copyR.W - 67, 20}, copyInk, fontBodyBold, alignLeft, true)
	addHit("diag-copy", copyR, func() { c.CopyBotPassportCard() })

	saveFill, saveBrd, saveInk := th.Surface, th.Border, th.Ink
	if lastAutoFixFailed {
		saveFill, saveBrd, saveInk = th.CtaIdleBg, th.CtaIdleBg, th.CtaIdleInk
	} else if hoverID == "diag-save" {
		saveFill, saveBrd = th.SurfaceHover, th.BorderStrong
	}
	canvas.DrawCard(px(saveR.X), px(saveR.Y), px(saveR.W), px(saveR.H), px(8), px(1), saveFill, saveBrd)
	DrawIcon(canvas, "download", px(saveR.X+20), px(saveR.Y+10), px(14), saveInk)
	addText("Отчёт .txt", rectF{saveR.X + 40, saveR.Y + 7, saveR.W - 48, 20}, saveInk, fontBodyBold, alignLeft, true)
	addHit("diag-save", saveR, func() { c.SaveDiagReportToFile() })
}

func (c *Controller) renderDomainsPanel(
	canvas *Canvas,
	th Theme,
	s float64,
	hoverID string,
	doms config.DomainsDTO,
	page int,
	deps *diag.SiteDepsResult,
	blocked []core.RouteRadarEntry,
	addText func(string, rectF, Color, fontRole, textAlign, bool),
	addHit func(string, rectF, func()),
) (bool, rectF) {
	px := func(v float64) float64 { return v * s }
	const pad = 18.0
	const fullW = float64(BaseWindowWidth) - pad*2 // 684

	c.renderSubHeader(canvas, th, s, hoverID, "Домены и трафик", addText, addHit)

	// Top full-width Input bar card (y=62, h=52)
	inCard := rectF{pad, 62, fullW, 52}
	canvas.DrawCard(px(inCard.X), px(inCard.Y), px(inCard.W), px(inCard.H), px(10), px(1), th.Surface, th.Border)

	editOuter := rectF{pad + 10, 72, 352, 32}
	canvas.DrawCard(px(editOuter.X), px(editOuter.Y), px(editOuter.W), px(editOuter.H), px(8), px(1), th.StatusCardBg, th.BorderStrong)
	editInner := rectF{editOuter.X + 8, editOuter.Y + 6, editOuter.W - 16, editOuter.H - 12}

	addBtn := rectF{pad + 370, 72, 138, 32}
	addFill := th.CtaIdleBg
	if hoverID == "dom-add" {
		addFill = Mix(th.CtaIdleBg, th.Muted, 0.20)
	}
	canvas.DrawCard(px(addBtn.X), px(addBtn.Y), px(addBtn.W), px(addBtn.H), px(8), px(1), addFill, addFill)
	DrawIcon(canvas, "plus", px(addBtn.X+14), px(addBtn.Y+9), px(14), th.CtaIdleInk)
	addText("Добавить", rectF{addBtn.X + 34, addBtn.Y + 6, addBtn.W - 40, 20}, th.CtaIdleInk, fontBodyBold, alignLeft, true)
	addHit("dom-add", addBtn, func() { c.TriggerAddDomain() })

	chkBtn := rectF{pad + 516, 72, 158, 32}
	chkFill, chkBrd := th.Well, th.BorderStrong
	if hoverID == "dom-check" {
		chkFill = th.SurfaceHover
	}
	canvas.DrawCard(px(chkBtn.X), px(chkBtn.Y), px(chkBtn.W), px(chkBtn.H), px(8), px(1), chkFill, chkBrd)
	DrawIcon(canvas, "search", px(chkBtn.X+12), px(chkBtn.Y+9), px(14), th.Ink)
	addText("Проверить сайт", rectF{chkBtn.X + 32, chkBtn.Y + 6, chkBtn.W - 38, 20}, th.Ink, fontBodyBold, alignLeft, true)
	addHit("dom-check", chkBtn, func() { c.TriggerDiscoverSite() })

	// 2-Column body below (y=124..446, h=322 -> strictly <= 448 toast clearance)
	const bodyY = 124.0
	const bodyH = 322.0
	const leftW = 404.0
	const rightX = pad + leftW + 12   // 434
	const rightW = fullW - leftW - 12 // 268

	listCard := rectF{pad, bodyY, leftW, bodyH}
	canvas.DrawCard(px(listCard.X), px(listCard.Y), px(listCard.W), px(listCard.H), px(10), px(1), th.Surface, th.Border)
	addText(fmt.Sprintf("Свои домены в туннеле (%d)", len(doms.CustomDomains)),
		rectF{pad + 14, bodyY + 10, leftW - 96, 18}, th.Ink, fontBodyBold, alignLeft, true)

	const perPage = 5
	total := len(doms.CustomDomains)
	maxPage := maxInt(0, (total-1)/perPage)
	if page > maxPage {
		page = maxPage
	}
	if total > perPage {
		prevRect := rectF{pad + leftW - 72, bodyY + 8, 26, 22}
		nextRect := rectF{pad + leftW - 40, bodyY + 8, 26, 22}
		canvas.DrawCard(px(prevRect.X), px(prevRect.Y), px(prevRect.W), px(prevRect.H), px(6), px(1), th.StatusCardBg, th.Border)
		canvas.DrawCard(px(nextRect.X), px(nextRect.Y), px(nextRect.W), px(nextRect.H), px(6), px(1), th.StatusCardBg, th.Border)
		addText("<", prevRect, th.Ink, fontBadge, alignCenter, true)
		addText(">", nextRect, th.Ink, fontBadge, alignCenter, true)
		addHit("dom-prev", prevRect, func() {
			c.mu.Lock()
			if c.domainPage > 0 {
				c.domainPage--
			}
			c.mu.Unlock()
			if c.hooks != nil {
				c.hooks.RequestRender()
			}
		})
		addHit("dom-next", nextRect, func() {
			c.mu.Lock()
			if c.domainPage < maxPage {
				c.domainPage++
			}
			c.mu.Unlock()
			if c.hooks != nil {
				c.hooks.RequestRender()
			}
		})
	}

	if total == 0 {
		addText("Своих доменов пока нет.\nВведите домен сверху и нажмите «Добавить».",
			rectF{pad + 18, bodyY + 128, leftW - 36, 44}, th.Faint, fontSmall, alignCenter, false)
	} else {
		start := page * perPage
		end := minInt(total, start+perPage)
		for idx := start; idx < end; idx++ {
			d := doms.CustomDomains[idx]
			ry := bodyY + 40 + float64(idx-start)*54
			rowRect := rectF{pad + 12, ry, leftW - 24, 44}
			canvas.DrawCard(px(rowRect.X), px(rowRect.Y), px(rowRect.W), px(rowRect.H), px(8), px(1), th.StatusCardBg, th.Border)
			addText(d, rectF{rowRect.X + 12, rowRect.Y + 11, rowRect.W - 102, 20}, th.Ink, fontBody, alignLeft, true)
			addText("PROXY", rectF{rowRect.X + rowRect.W - 88, rowRect.Y + 12, 48, 18}, th.Ok, fontBadge, alignCenter, true)

			delBtn := rectF{rowRect.X + rowRect.W - 34, rowRect.Y + 10, 24, 24}
			delFill := th.Surface
			if hoverID == "dom-del-"+d {
				delFill = th.ErrSoft
			}
			canvas.DrawCard(px(delBtn.X), px(delBtn.Y), px(delBtn.W), px(delBtn.H), px(6), px(1), delFill, th.Border)
			DrawIcon(canvas, "trash", px(delBtn.X+5), px(delBtn.Y+5), px(14), th.Err)
			domCopy := d
			addHit("dom-del-"+domCopy, delBtn, func() { c.TriggerRemoveDomain(domCopy) })
		}
	}

	// Right Column: Smart Site Check result OR built-in summary + recent RouteRadar SuspectedBlocked list
	depCard := rectF{rightX, bodyY, rightW, bodyH}
	depBorder := th.Border
	if deps != nil {
		depBorder = th.BorderStrong
		if deps.GeoBlockedOnNode || deps.VerdictCode == "GEO_403_NODE" || deps.VerdictCode == "DIRECT_BLOCKED" {
			depBorder = th.WarnBorder
		} else if deps.DNSPoisoned || deps.VerdictCode == "DNS_POISONED" {
			depBorder = th.ErrBorder
		}
	}
	canvas.DrawCard(px(depCard.X), px(depCard.Y), px(depCard.W), px(depCard.H), px(10), px(1), th.StatusCardBg, depBorder)
	if deps != nil {
		addText(deps.Domain, rectF{rightX + 14, bodyY + 12, rightW - 28, 20}, th.Ink, fontBodyBold, alignLeft, true)
		verdictTxt, verdictCol := formatSiteVerdictBadge(deps, th)
		addText(verdictTxt, rectF{rightX + 14, bodyY + 34, rightW - 28, 18}, verdictCol, fontBadge, alignLeft, true)
		addText(deps.Summary, rectF{rightX + 14, bodyY + 55, rightW - 28, 52}, th.Muted, fontSmall, alignLeft, false)

		if len(deps.CompanionDomains) > 0 {
			addText("Связанные домены:", rectF{rightX + 14, bodyY + 112, rightW - 28, 17}, th.Ink, fontBadge, alignLeft, true)
			shown := deps.CompanionDomains
			if len(shown) > 6 {
				shown = shown[:6]
			}
			addText(strings.Join(shown, "\n"),
				rectF{rightX + 14, bodyY + 131, rightW - 28, 138}, th.Faint, fontSmall, alignLeft, false)
		} else {
			addText("Дополнительных доменов Auth/CDN не найдено.",
				rectF{rightX + 14, bodyY + 112, rightW - 28, 34}, th.Faint, fontSmall, alignLeft, false)
		}

		actionBtn := rectF{rightX + 14, bodyY + bodyH - 44, rightW - 28, 32}
		if deps.RecommendedAction == "switch_node" || deps.GeoBlockedOnNode || deps.VerdictCode == "GEO_403_NODE" {
			bFill := th.WarnSoft
			if hoverID == "dom-switch-node" {
				bFill = Mix(bFill, th.Warn, 0.16)
			}
			canvas.DrawCard(px(actionBtn.X), px(actionBtn.Y), px(actionBtn.W), px(actionBtn.H), px(8), px(1), bFill, th.WarnBorder)
			addText("Сменить узел", actionBtn, th.Warn, fontBodyBold, alignCenter, true)
			addHit("dom-switch-node", actionBtn, func() { c.TriggerAdviceAction("switch_node") })
		} else if len(deps.AllToAdd) > 0 {
			bFill := th.OkSoft
			if hoverID == "dom-batch" {
				bFill = Mix(bFill, th.Ok, 0.14)
			}
			canvas.DrawCard(px(actionBtn.X), px(actionBtn.Y), px(actionBtn.W), px(actionBtn.H), px(8), px(1), bFill, th.OkBorder)
			btnLbl := "+ В обход"
			if len(deps.AllToAdd) > 1 {
				btnLbl = fmt.Sprintf("+ В обход (%d)", len(deps.AllToAdd))
			}
			addText(btnLbl, actionBtn, th.Ok, fontBodyBold, alignCenter, true)
			addHit("dom-batch", actionBtn, func() { c.TriggerAddBatchDomains() })
		}
	} else {
		addText("Как работает Умный обход", rectF{rightX + 14, bodyY + 12, rightW - 28, 18}, th.Ink, fontBodyBold, alignLeft, true)
		addText(fmt.Sprintf("Встроено правил AI/IDE: %d\nНапрямую (РФ/банки): %d", doms.BuiltinCount, doms.DirectCount),
			rectF{rightX + 14, bodyY + 34, rightW - 28, 34}, th.Muted, fontSmall, alignLeft, false)

		if len(blocked) > 0 {
			canvas.DrawLineAA(px(rightX+12), px(bodyY+75), px(rightX+rightW-12), px(bodyY+75), px(1), th.Border)
			addText("Заблокированы (RouteRadar)", rectF{rightX + 14, bodyY + 81, rightW - 28, 17}, th.Warn, fontBadge, alignLeft, true)
			maxItems := minInt(3, len(blocked))
			for i := 0; i < maxItems; i++ {
				dom := strings.TrimSpace(blocked[i].Domain)
				if dom == "" {
					continue
				}
				ry := bodyY + 102 + float64(i)*42
				rowR := rectF{rightX + 10, ry, rightW - 20, 36}
				canvas.DrawCard(px(rowR.X), px(rowR.Y), px(rowR.W), px(rowR.H), px(8), px(1), th.Surface, th.Border)
				addText(dom, rectF{rowR.X + 8, rowR.Y + 9, rowR.W - 98, 18}, th.Ink, fontSmall, alignLeft, true)

				addBtn := rectF{rowR.X + rowR.W - 84, rowR.Y + 6, 78, 24}
				hitID := "dom-radar-" + dom
				aFill := th.OkSoft
				if hoverID == hitID {
					aFill = Mix(aFill, th.Ok, 0.14)
				}
				canvas.DrawCard(px(addBtn.X), px(addBtn.Y), px(addBtn.W), px(addBtn.H), px(6), px(1), aFill, th.OkBorder)
				addText("+ В обход", addBtn, th.Ok, fontBadge, alignCenter, true)
				domCopy := dom
				addHit(hitID, addBtn, func() { c.TriggerAddQuickDomain(domCopy) })
			}
			addText("Сайты с обрывом DIRECT (ТСПУ/таймаут) попадают сюда автоматически.",
				rectF{rightX + 14, bodyY + 232, rightW - 28, 76}, th.Faint, fontSmall, alignLeft, false)
		} else {
			addText("Свои домены действуют и в «Точечный (PAC)», и в «Точечный (TUN)». Введите адрес сверху и нажмите «Проверить сайт» — проверка найдёт DNS-подмену, блок ТСПУ, 403 гео-блок и связанные API/CDN.",
				rectF{rightX + 14, bodyY + 78, rightW - 28, 138}, th.Faint, fontSmall, alignLeft, false)
			addText("Свежих блокировок RouteRadar пока нет.",
				rectF{rightX + 14, bodyY + 226, rightW - 28, 60}, th.Faint, fontSmall, alignLeft, false)
		}
	}

	return true, editInner
}

func (c *Controller) renderSettingsPanel(
	canvas *Canvas,
	th Theme,
	s float64,
	hoverID string,
	st engine.StatusDTO,
	cfg config.PublicConfigDTO,
	addText func(string, rectF, Color, fontRole, textAlign, bool),
	addHit func(string, rectF, func()),
) {
	px := func(v float64) float64 { return v * s }
	const pad = 18.0
	const leftW = 388.0
	const rightX = 420.0
	const rightW = 282.0

	c.renderSubHeader(canvas, th, s, hoverID, "Настройки", addText, addHit)

	// --- Left Column: System, Proxy & Tray Switches (y=60..366 <= 448) ---
	addText("Система, прокси и трей", rectF{pad, 60, leftW, 16}, th.Muted, fontSmall, alignLeft, true)
	switches := []struct {
		id    string
		title string
		sub   string
		on    bool
		act   func()
	}{
		{"sw-proxy", "Системный прокси Windows", "WinINet PAC + AG_LS_PROXY для Antigravity IDE", cfg.ApplySystemProxy, func() { c.ToggleSettingBool("proxy") }},
		{"sw-failclosed", "Защищённый регион (Fail-closed)", "Не менять страну молча при сбое узла", cfg.FailClosedRegion, func() { c.ToggleSettingBool("failclosed") }},
		{"sw-autostart", "Автозапуск с Windows", "Старт свёрнутым в трей при входе в систему", cfg.Autostart, func() { c.ToggleSettingBool("autostart") }},
		{"sw-tray", "Всегда показывать в трее", "Восстанавливает значок после перезапуска Explorer", cfg.AlwaysTray, func() { c.ToggleSettingBool("tray") }},
	}

	for i, sw := range switches {
		ry := 84 + float64(i)*72
		r := rectF{pad, ry, leftW, 62}
		fill, brd := th.Surface, th.Border
		if hoverID == sw.id {
			fill, brd = th.SurfaceHover, th.BorderStrong
		}
		canvas.DrawCard(px(r.X), px(r.Y), px(r.W), px(r.H), px(10), px(1), fill, brd)

		textW := r.W - 76
		addText(sw.title, rectF{r.X + 14, r.Y + 11, textW, 18}, th.Ink, fontBodyBold, alignLeft, true)
		addText(sw.sub, rectF{r.X + 14, r.Y + 33, textW, 18}, th.Faint, fontSmall, alignLeft, true)

		pill := rectF{r.X + r.W - 56, r.Y + 20, 42, 22}
		pFill, pBrd := th.Well, th.BorderStrong
		knobX := pill.X + 3
		knobCol := th.SwitchKnobOff
		if sw.on {
			pFill, pBrd = th.Accent, th.Accent
			knobX = pill.X + pill.W - 19
			knobCol = RGB(255, 255, 255)
		}
		canvas.DrawCard(px(pill.X), px(pill.Y), px(pill.W), px(pill.H), px(11), px(1), pFill, pBrd)
		canvas.FillCircle(px(knobX+8), px(pill.Y+11), px(7.5), knobCol)

		act := sw.act
		addHit(sw.id, r, act)
	}

	// --- Right Column: Theme, Local Ports & Quit ---
	addText("Оформление и программа", rectF{rightX, 62, rightW, 18}, th.Muted, fontSmall, alignLeft, true)

	thR := rectF{rightX, 84, rightW, 60}
	thFill, thBrd := th.Surface, th.Border
	if hoverID == "sw-theme" {
		thFill, thBrd = th.SurfaceHover, th.BorderStrong
	}
	canvas.DrawCard(px(thR.X), px(thR.Y), px(thR.W), px(thR.H), px(10), px(1), thFill, thBrd)
	addText("Тёмная тема", rectF{thR.X + 14, thR.Y + 10, thR.W - 76, 18}, th.Ink, fontBodyBold, alignLeft, true)
	addText("Карбон / тёплый фарфор", rectF{thR.X + 14, thR.Y + 31, thR.W - 76, 18}, th.Faint, fontSmall, alignLeft, true)

	tpill := rectF{thR.X + thR.W - 56, thR.Y + 19, 42, 22}
	tpFill, tpBrd := th.Well, th.BorderStrong
	tKnobX := tpill.X + 3
	tKnobCol := th.SwitchKnobOff
	if th.Dark {
		tpFill, tpBrd = th.Accent, th.Accent
		tKnobX = tpill.X + tpill.W - 19
		tKnobCol = RGB(255, 255, 255)
	}
	canvas.DrawCard(px(tpill.X), px(tpill.Y), px(tpill.W), px(tpill.H), px(11), px(1), tpFill, tpBrd)
	canvas.FillCircle(px(tKnobX+8), px(tpill.Y+11), px(7.5), tKnobCol)
	addHit("sw-theme", thR, func() { c.ToggleTheme() })

	isFullTUN := (st.TUNActive && st.FullTUN) || (!st.TUNActive && strings.EqualFold(cfg.Mode, "tun") && cfg.FullTUN)
	modeTxt := "Точечный (Smart PAC)"
	if st.TUNActive {
		if st.FullTUN {
			modeTxt = fmt.Sprintf("Весь ПК (TUN · TCP:%d)", st.TUNTCPFlows)
		} else {
			modeTxt = fmt.Sprintf("Точечный (TUN · TCP:%d)", st.TUNTCPFlows)
		}
	} else if strings.EqualFold(cfg.Mode, "tun") {
		if !st.IsElevated {
			modeTxt = "TUN (нужны права Админа)"
		} else if strings.TrimSpace(st.TUNLastError) != "" {
			modeTxt = "TUN (ошибка запуска)"
		} else if isFullTUN {
			modeTxt = "Весь ПК (TUN · не запущен)"
		} else {
			modeTxt = "Точечный (TUN · не запущен)"
		}
	}

	httpAddr := st.HTTPAddr
	if httpAddr == "" {
		httpAddr = fmt.Sprintf("127.0.0.1:%d", config.DefaultHTTPProxyPort)
	}
	socksAddr := st.SOCKS5Addr
	if socksAddr == "" {
		socksAddr = fmt.Sprintf("127.0.0.1:%d", config.DefaultSOCKSPort)
	}
	infoCard := rectF{rightX, 156, rightW, 122}
	canvas.DrawCard(px(infoCard.X), px(infoCard.Y), px(infoCard.W), px(infoCard.H), px(10), px(1), th.StatusCardBg, th.Border)
	addText("Локальные адреса и сборка", rectF{rightX + 14, 162, rightW - 28, 17}, th.Ink, fontBodyBold, alignLeft, true)
	addText("HTTP / PAC: "+httpAddr, rectF{rightX + 14, 181, rightW - 28, 15}, th.Muted, fontSmall, alignLeft, true)
	addText("SOCKS5 (TG): "+socksAddr, rectF{rightX + 14, 198, rightW - 28, 15}, th.Muted, fontSmall, alignLeft, true)
	addText("Режим: "+modeTxt, rectF{rightX + 14, 215, rightW - 28, 15}, th.Muted, fontSmall, alignLeft, true)
	appVer := strings.TrimSpace(st.AppVersion)
	if appVer == "" {
		appVer = core.AppVersion
	}
	addText(fmt.Sprintf("Версия %s · PTM3 v%d · Win32 Go", appVer, st.ManifestVersion), rectF{rightX + 14, 232, rightW - 28, 15}, th.Faint, fontSmall, alignLeft, true)
	tunLine, tunLineCol := "Права: пользователь (UAC для TUN)", th.Faint
	if st.TUNActive {
		scopeName := "Точечный TUN"
		if st.FullTUN {
			scopeName = "Весь ПК TUN"
		}
		tunLine, tunLineCol = fmt.Sprintf("%s UP · TCP:%d · IP:%d", scopeName, st.TUNTCPFlows, st.TUNFakeIPs), th.Ok
	} else if strings.TrimSpace(st.TUNLastError) != "" {
		tunLine, tunLineCol = "TUN: "+strings.TrimSpace(st.TUNLastError), th.Err
	} else if st.IsElevated {
		tunLine, tunLineCol = "Права: Администратор (TUN готов)", th.Muted
	}
	addText(tunLine, rectF{rightX + 14, 249, rightW - 28, 16}, tunLineCol, fontSmall, alignLeft, true)

	// DPI Transport Profile Switcher (y=288, h=102; strictly above toast clearance <= 448)
	activeProf := strings.ToLower(strings.TrimSpace(cfg.Profile))
	if activeProf == "" {
		activeProf = "auto"
	}
	profCard := rectF{rightX, 288, rightW, 102}
	canvas.DrawCard(px(profCard.X), px(profCard.Y), px(profCard.W), px(profCard.H), px(10), px(1), th.StatusCardBg, th.Border)
	addText("Профиль обхода DPI", rectF{rightX + 14, 298, rightW - 28, 18}, th.Ink, fontBodyBold, alignLeft, true)
	profHint, profHintCol := "Авто (Phantom-TLS) · оптимально", th.Faint
	if activeProf == "ip-bypass" || activeProf == "stealth" {
		profHint, profHintCol = "Резерв Hydra-16 · верните «Авто»", th.Warn
	}
	addText(profHint, rectF{rightX + 14, 318, rightW - 28, 16}, profHintCol, fontSmall, alignLeft, true)

	profOpts := []struct {
		id    string
		code  string
		label string
	}{
		{"prof-auto", "auto", "Авто"},
		{"prof-stealth", "stealth", "Анти-16КБ"},
		{"prof-cf", "ip-bypass", "Резерв CF"},
	}
	const profGap = 6.0
	profBtnW := (rightW - 24 - 2*profGap) / 3.0
	for i, po := range profOpts {
		bx := rightX + 12 + float64(i)*(profBtnW+profGap)
		br := rectF{bx, 342, profBtnW, 38}
		bFill, bBrd, bInk, bFont := th.Surface, th.Border, th.Muted, fontSmall
		if activeProf == po.code {
			bFill, bBrd, bInk, bFont = th.Well, th.Ink, th.Ink, fontBadge
		} else if hoverID == po.id {
			bFill, bBrd, bInk = th.SurfaceHover, th.BorderStrong, th.Ink
		}
		canvas.DrawCard(px(br.X), px(br.Y), px(br.W), px(br.H), px(8), px(1), bFill, bBrd)
		addText(po.label, rectF{br.X + 4, br.Y + 10, br.W - 8, 18}, bInk, bFont, alignCenter, true)
		code := po.code
		addHit(po.id, br, func() { c.SetProfile(code) })
	}

	// Explicit Full Exit Button (y=402, h=40 -> bottom 442 <= 448 toast clearance)
	quitR := rectF{rightX, 402, rightW, 40}
	qFill, qBrd, qInk := th.Surface, th.Border, th.Ink
	if hoverID == "set-quit" {
		qFill, qBrd, qInk = th.ErrSoft, th.ErrBorder, th.Err
	}
	canvas.DrawCard(px(quitR.X), px(quitR.Y), px(quitR.W), px(quitR.H), px(8), px(1), qFill, qBrd)
	DrawIcon(canvas, "exit", px(quitR.X+38), px(quitR.Y+13), px(14), qInk)
	addText("Выйти из PixelTunnel", rectF{quitR.X + 58, quitR.Y + 10, quitR.W - 66, 20}, qInk, fontBodyBold, alignLeft, true)
	addHit("set-quit", quitR, func() {
		if c.hooks != nil {
			c.hooks.QuitApp()
		}
	})
}

func lastCompletedFixTitle(steps []diag.FixStepResult) string {
	for i := len(steps) - 1; i >= 0; i-- {
		if steps[i].Status == "ok" && strings.TrimSpace(steps[i].Title) != "" {
			return strings.TrimSpace(steps[i].Title)
		}
	}
	return ""
}

func providerExitTagForService(serviceName string, routes map[string]core.ProviderRouteSnapshot) string {
	if len(routes) == 0 {
		return ""
	}
	low := strings.ToLower(strings.TrimSpace(serviceName))
	key := "default"
	switch {
	case strings.Contains(low, "gemini") || strings.Contains(low, "antigravity"):
		key = string(core.AIProviderGemini)
	case strings.Contains(low, "claude"):
		key = string(core.AIProviderClaude)
	case strings.Contains(low, "openai") || strings.Contains(low, "chatgpt") || strings.Contains(low, "codex"):
		key = string(core.AIProviderOpenAI)
	}
	snap, ok := routes[key]
	if !ok {
		snap, ok = routes[string(core.AIProviderDefault)]
	}
	if !ok {
		return ""
	}
	reg := strings.ToUpper(strings.TrimSpace(snap.Region))
	carrier := shortCarrierBadge(snap.Carrier)
	switch {
	case reg != "" && carrier != "":
		return reg + " · " + carrier
	case reg != "":
		return reg
	case carrier != "":
		return carrier
	default:
		return strings.TrimSpace(snap.Node)
	}
}

func shortCarrierBadge(raw string) string {
	low := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case strings.Contains(low, "phantom"):
		return "Phantom-TLS"
	case strings.Contains(low, "hydra"):
		return "Hydra-16"
	case strings.Contains(low, "mux") || strings.Contains(low, "pwp"):
		return "PWP-5"
	default:
		return strings.TrimSpace(raw)
	}
}

func formatSiteVerdictBadge(deps *diag.SiteDepsResult, th Theme) (string, Color) {
	if deps == nil {
		return "", th.Muted
	}
	latSuffix := ""
	if deps.LatencyMs > 0 {
		latSuffix = fmt.Sprintf(" · %d мс", deps.LatencyMs)
	}
	switch {
	case deps.VerdictCode == "DNS_POISONED" || deps.DNSPoisoned:
		return "DNS-подмена" + latSuffix, th.Err
	case deps.VerdictCode == "GEO_403_NODE" || deps.GeoBlockedOnNode:
		return "403 Гео на узле" + latSuffix, th.Warn
	case deps.VerdictCode == "DIRECT_BLOCKED":
		return "Блок ТСПУ" + latSuffix, th.Warn
	case deps.VerdictCode == "TUNNEL_STALLED":
		return "Сбой туннеля" + latSuffix, th.Err
	case deps.VerdictCode == "SITE_UNREACHABLE_BOTH":
		return "Сайт недоступен" + latSuffix, th.Err
	default:
		return fmt.Sprintf("Маршрут: %s%s", deps.PACRoute, latSuffix), th.Ok
	}
}

func (c *Controller) renderDonatePanel(
	canvas *Canvas,
	th Theme,
	s float64,
	hoverID string,
	st engine.StatusDTO,
	addText func(string, rectF, Color, fontRole, textAlign, bool),
	addHit func(string, rectF, func()),
) {
	px := func(v float64) float64 { return v * s }
	const pad = 18.0
	const cardW = float64(BaseWindowWidth) - pad*2

	c.renderSubHeader(canvas, th, s, hoverID, "Поддержать проект", addText, addHit)

	addText("PixelTunnel и серверы обхода бесплатны. Любой донат помогает оплачивать VPS в разных странах.",
		rectF{pad, 66, cardW, 24}, th.Muted, fontSmall, alignLeft, true)

	donateURL := strings.TrimSpace(st.DonateURL)
	if donateURL == "" {
		donateURL = strings.TrimSpace(DonateURL)
	}
	displayURL := strings.TrimPrefix(donateURL, "https://")
	if displayURL == "" {
		displayURL = "t.me/tribute/app?startapp=dU4B"
	}

	// Card 1: Telegram Tribute (y=102..198, h=96)
	tribCard := rectF{pad, 102, cardW, 96}
	tribFill, tribBrd := th.Surface, th.Border
	if hoverID == "donate-open-url" {
		tribFill, tribBrd = th.SurfaceHover, th.WarnBorder
	}
	canvas.DrawCard(px(tribCard.X), px(tribCard.Y), px(tribCard.W), px(tribCard.H), px(10), px(1), tribFill, tribBrd)
	DrawIcon(canvas, "heart", px(tribCard.X+16), px(tribCard.Y+18), px(16), th.Warn)
	addText("Telegram Tribute", rectF{tribCard.X + 40, tribCard.Y + 15, cardW - 196, 22}, th.Ink, fontBodyBold, alignLeft, true)
	addText("Быстрая поддержка в Telegram (карта РФ, Stars и др.)", rectF{tribCard.X + 16, tribCard.Y + 41, cardW - 172, 18}, th.Muted, fontSmall, alignLeft, true)
	addText(displayURL, rectF{tribCard.X + 16, tribCard.Y + 65, cardW - 172, 18}, th.Faint, fontSmall, alignLeft, true)

	openBtn := rectF{tribCard.X + cardW - 144, tribCard.Y + 30, 128, 36}
	openFill := th.WarnSoft
	if hoverID == "donate-open-url" {
		openFill = Mix(openFill, th.Warn, 0.16)
	}
	canvas.DrawCard(px(openBtn.X), px(openBtn.Y), px(openBtn.W), px(openBtn.H), px(8), px(1), openFill, th.WarnBorder)
	addText("Открыть →", openBtn, th.Warn, fontBodyBold, alignCenter, true)
	urlCopy := donateURL
	addHit("donate-open-url", openBtn, func() {
		if c.hooks != nil && urlCopy != "" {
			c.hooks.OpenExternalURL(urlCopy)
		}
	})

	// Card 2: Direct Bank Card Transfer (y=214..310, h=96)
	cardBox := rectF{pad, 214, cardW, 96}
	cardFill, cardBrd := th.Surface, th.Border
	if hoverID == "donate-copy-card" {
		cardFill, cardBrd = th.SurfaceHover, th.BorderStrong
	}
	canvas.DrawCard(px(cardBox.X), px(cardBox.Y), px(cardBox.W), px(cardBox.H), px(10), px(1), cardFill, cardBrd)
	addText("Перевод на карту (МИР)", rectF{cardBox.X + 16, cardBox.Y + 14, cardW - 172, 20}, th.Muted, fontSmall, alignLeft, true)
	addText(DonateCard, rectF{cardBox.X + 16, cardBox.Y + 38, cardW - 172, 24}, th.Ink, fontTitle, alignLeft, true)
	addText("Нажмите «Скопировать» и переведите любую сумму в приложении банка", rectF{cardBox.X + 16, cardBox.Y + 67, cardW - 172, 18}, th.Faint, fontSmall, alignLeft, true)

	copyBtn := rectF{cardBox.X + cardW - 144, cardBox.Y + 30, 128, 36}
	copyFill, copyBrd := th.Well, th.BorderStrong
	if hoverID == "donate-copy-card" {
		copyFill = th.SurfaceHover
	}
	canvas.DrawCard(px(copyBtn.X), px(copyBtn.Y), px(copyBtn.W), px(copyBtn.H), px(8), px(1), copyFill, copyBrd)
	addText("Скопировать", copyBtn, th.Ink, fontBodyBold, alignCenter, true)
	addHit("donate-copy-card", copyBtn, func() {
		c.CopyDonateCard()
	})

	addText("Спасибо за поддержку — все серверы и обновления остаются бесплатными.",
		rectF{pad, 330, cardW, 20}, th.Faint, fontSmall, alignCenter, true)
}
